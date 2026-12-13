import ctypes
from ctypes import wintypes
import os
import shutil
import stat
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from agent import export_html
from classifier import CAUTION, KEEP, SAFE, ClassifiedItem, classify_results
from scanner import ScanItem, ScanResult, find_duplicates, get_disk_usage, scan_drive
from win_tweaks import (
    PerfTweak,
    WinCleanTask,
    apply_perf_tweak,
    create_restore_point,
    get_perf_tweaks,
    get_win_clean_tasks,
    is_admin,
    run_win_clean_task,
)

FO_DELETE = 3
FOF_SILENT = 0x0004
FOF_NOCONFIRMATION = 0x0010
FOF_ALLOWUNDO = 0x0040
FOF_NOERRORUI = 0x0400


class SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("wFunc", wintypes.UINT),
        ("pFrom", wintypes.LPCWSTR),
        ("pTo", wintypes.LPCWSTR),
        ("fFlags", wintypes.WORD),
        ("fAnyOperationsAborted", wintypes.BOOL),
        ("hNameMappings", ctypes.c_void_p),
        ("lpszProgressTitle", wintypes.LPCWSTR),
    ]


def send_to_recycle_bin(path: str) -> None:
    op = SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = path + "\0\0"
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    op.fAnyOperationsAborted = False
    op.hNameMappings = None
    op.lpszProgressTitle = None
    res = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    if res != 0:
        raise OSError(f"SHFileOperationW failed with code {res}")


def _on_rm_error(func, path, exc_info):
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def delete_item(item: ClassifiedItem) -> str:
    if item.path.lower() == "c:\\$recycle.bin":
        subprocess.run(
            ["powershell", "-NoProfile", "-Command", "Clear-RecycleBin -DriveLetter C -Force -ErrorAction SilentlyContinue"],
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return "deleted"

    if item.safety != SAFE:
        send_to_recycle_bin(item.path)
        return "recycled"

    if os.path.isfile(item.path):
        try:
            os.chmod(item.path, stat.S_IWRITE)
        except OSError:
            pass
        os.remove(item.path)
        return "deleted"

    if os.path.isdir(item.path):
        if item.path.lower().endswith("\\temp"):
            for entry in os.scandir(item.path):
                try:
                    if entry.is_dir(follow_symlinks=False):
                        shutil.rmtree(entry.path, onerror=_on_rm_error)
                    else:
                        try:
                            os.chmod(entry.path, stat.S_IWRITE)
                        except OSError:
                            pass
                        os.remove(entry.path)
                except OSError:
                    pass
        else:
            shutil.rmtree(item.path, onerror=_on_rm_error)
        return "deleted"

    return "skipped"


def fmt_size(size_bytes: int) -> str:
    gb = size_bytes / (1024**3)
    if gb >= 0.1:
        return f"{gb:.2f} ГБ"
    return f"{size_bytes / (1024**2):.1f} МБ"


def get_available_drives() -> list[str]:
    drives = []
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    for i in range(26):
        if bitmask & (1 << i):
            d = f"{chr(65 + i)}:\\"
            if ctypes.windll.kernel32.GetDriveTypeW(d) == 3:
                drives.append(d)
    return drives or ["C:\\"]


class ScrollableFrame(ttk.Frame):
    def __init__(self, parent: tk.Widget) -> None:
        super().__init__(parent)
        bg = ttk.Style().lookup("TFrame", "background") or "SystemButtonFace"
        self.canvas = tk.Canvas(self, borderwidth=0, highlightthickness=0, background=bg)
        self.vsb = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = ttk.Frame(self.canvas)
        self.inner_id = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self.vsb.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.vsb.pack(side="right", fill="y")
        self.inner.bind("<Configure>", lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self.inner_id, width=e.width))


class DiskCleanerApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.admin = is_admin()
        role = "Администратор" if self.admin else "Обычный пользователь"
        self.title(f"Disk Cleaner & Windows Optimizer ({role})")
        self.geometry("1040x700")
        self.minsize(880, 560)

        style = ttk.Style(self)
        for theme in ("vista", "winnative", "xpnative", "default"):
            if theme in style.theme_names():
                style.theme_use(theme)
                break
        style.configure("Treeview", rowheight=22, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))

        self.all_items: list[ClassifiedItem] = []
        self.last_scan: ScanResult | None = None
        self.last_grouped: dict[str, list[ClassifiedItem]] | None = None
        self.iid_to_item: dict[str, ClassifiedItem] = {}

        self.dup_groups: list[list[ScanItem]] = []
        self.dup_iid_map: dict[str, tuple[int, ScanItem]] = {}

        self.win_tasks: list[WinCleanTask] = []
        self.win_vars: dict[str, tk.BooleanVar] = {}

        self.perf_tweaks: list[PerfTweak] = []
        self.perf_vars: dict[str, tk.BooleanVar] = {}

        self.is_busy = False

        self._build_header()
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        self.tab_disk = ttk.Frame(self.notebook, padding=8)
        self.tab_dups = ttk.Frame(self.notebook, padding=8)
        self.tab_win = ttk.Frame(self.notebook, padding=8)
        self.tab_perf = ttk.Frame(self.notebook, padding=8)

        self.notebook.add(self.tab_disk, text="Анализ и очистка диска")
        self.notebook.add(self.tab_dups, text="Поиск дубликатов")
        self.notebook.add(self.tab_win, text="Мусор Windows и драйверы")
        self.notebook.add(self.tab_perf, text="Оптимизация FPS и инпут-лага")

        self._build_disk_tab()
        self._build_dups_tab()
        self._build_win_tab()
        self._build_perf_tab()

        self._refresh_disk_label()
        self.after(200, self.refresh_win_tasks)
        self.after(300, self.refresh_perf_tweaks)

    def _build_header(self) -> None:
        hdr = ttk.Frame(self, padding=(8, 6))
        hdr.pack(fill="x")

        status_txt = (
            "Права: Администратор"
            if self.admin
            else "Права: Обычный пользователь (для системных настроек и драйверов нужны права администратора)"
        )
        ttk.Label(hdr, text=status_txt, font=("Segoe UI", 9)).pack(side="left")

        if not self.admin:
            ttk.Button(hdr, text="Перезапустить от администратора", command=self.restart_as_admin).pack(side="right")

        self.global_progress = ttk.Progressbar(hdr, mode="indeterminate", length=150)
        self.global_progress.pack(side="right", padx=(0, 8))

    def restart_as_admin(self) -> None:
        script = os.path.abspath(__file__)
        exe = sys.executable.replace("python.exe", "pythonw.exe")
        if not os.path.exists(exe):
            exe = sys.executable
        res = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, f'"{script}"', os.path.dirname(script), 1)
        if res > 32:
            self.destroy()

    def _set_busy(self, busy: bool) -> None:
        self.is_busy = busy
        if busy:
            self.global_progress.start(12)
        else:
            self.global_progress.stop()

    def _build_disk_tab(self) -> None:
        top = ttk.Frame(self.tab_disk)
        top.pack(fill="x", pady=(0, 6))

        ttk.Label(top, text="Диск:").pack(side="left", padx=(0, 4))
        self.drive_var = tk.StringVar(value=get_available_drives()[0])
        self.drive_combo = ttk.Combobox(
            top, textvariable=self.drive_var, values=get_available_drives(), width=6, state="readonly"
        )
        self.drive_combo.pack(side="left", padx=(0, 10))
        self.drive_combo.bind("<<ComboboxSelected>>", lambda e: self._refresh_disk_label())

        self.skip_win_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(top, text="Пропустить C:\\Windows", variable=self.skip_win_var).pack(
            side="left", padx=(0, 10)
        )

        ttk.Label(top, text="Файлы от (МБ):").pack(side="left", padx=(0, 4))
        self.min_mb_var = tk.StringVar(value="500")
        ttk.Combobox(
            top, textvariable=self.min_mb_var, values=["100", "250", "500", "1024"], width=5, state="readonly"
        ).pack(side="left", padx=(0, 10))

        self.scan_btn = ttk.Button(top, text="Сканировать", command=self.start_scan)
        self.scan_btn.pack(side="left")

        self.disk_label = ttk.Label(top, text="")
        self.disk_label.pack(side="right")

        flt = ttk.Frame(self.tab_disk)
        flt.pack(fill="x", pady=(0, 6))

        self.filter_var = tk.StringVar(value="ALL")
        for key, label in [
            ("ALL", "Все"),
            (SAFE, "Безопасно (SAFE)"),
            (CAUTION, "Проверить (CAUTION)"),
            (KEEP, "Системное (KEEP)"),
        ]:
            ttk.Radiobutton(
                flt, text=label, value=key, variable=self.filter_var, command=self._populate_tree
            ).pack(side="left", padx=(0, 10))

        ttk.Button(flt, text="Снять выделение", command=self.clear_selection).pack(side="right")
        ttk.Button(flt, text="Выбрать все SAFE", command=self.select_all_safe).pack(side="right", padx=(0, 6))

        tbl_wrap = ttk.Frame(self.tab_disk)
        tbl_wrap.pack(fill="both", expand=True)

        cols = ("status", "size", "category", "path")
        self.tree = ttk.Treeview(tbl_wrap, columns=cols, show="headings", selectmode="extended")
        self.tree.heading("status", text="Уровень")
        self.tree.heading("size", text="Размер")
        self.tree.heading("category", text="Категория")
        self.tree.heading("path", text="Путь (Ctrl/Shift + клик для множественного выбора)")

        self.tree.column("status", width=110, anchor="w", stretch=False)
        self.tree.column("size", width=90, anchor="e", stretch=False)
        self.tree.column("category", width=190, anchor="w", stretch=False)
        self.tree.column("path", width=590, anchor="w", stretch=True)

        self.tree.tag_configure(SAFE, foreground="#006400")
        self.tree.tag_configure(CAUTION, foreground="#9a5b00")
        self.tree.tag_configure(KEEP, foreground="#9b0000")

        sb = ttk.Scrollbar(tbl_wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)

        details = ttk.LabelFrame(self.tab_disk, text="Описание выбранного объекта", padding=6)
        details.pack(fill="x", pady=6)

        self.detail_title = ttk.Label(details, text="Нажмите «Сканировать», чтобы найти крупные файлы и папки.")
        self.detail_title.pack(anchor="w")
        self.detail_hint = ttk.Label(details, text="", foreground="#555555")
        self.detail_hint.pack(anchor="w")

        btm = ttk.Frame(self.tab_disk)
        btm.pack(fill="x")

        self.selected_label = ttk.Label(
            btm, text="Выбрано: 0 (0.0 МБ)  |  SAFE удаляются напрямую, остальные — в Корзину"
        )
        self.selected_label.pack(side="left")

        self.delete_btn = ttk.Button(btm, text="Удалить выбранное", command=self.delete_selected)
        self.delete_btn.pack(side="right")
        ttk.Button(btm, text="Открыть в Проводнике", command=self.open_in_explorer).pack(side="right", padx=(0, 6))
        ttk.Button(btm, text="Сохранить HTML-отчёт", command=self.save_html_report).pack(side="right", padx=(0, 6))

    def _refresh_disk_label(self) -> None:
        drive = self.drive_var.get()
        total, used, free = get_disk_usage(drive)
        self.disk_label.config(text=f"Всего: {fmt_size(total)} | Занято: {fmt_size(used)} | Свободно: {fmt_size(free)}")

    def start_scan(self) -> None:
        if self.is_busy:
            return
        self._set_busy(True)
        self.detail_title.config(text="Сканирую диск... Подождите 20–30 секунд.")
        self.detail_hint.config(text="")
        drive = self.drive_var.get()
        skip_win = self.skip_win_var.get()
        min_mb = int(self.min_mb_var.get())

        def worker() -> None:
            try:
                res: ScanResult = scan_drive(drive=drive, min_file_mb=min_mb, min_dir_mb=500, skip_windows=skip_win)
                grouped = classify_results(res)
                items = grouped[SAFE] + grouped[CAUTION] + grouped[KEEP]
                self.after(0, lambda: self._on_scan_done(res, grouped, items))
            except Exception as exc:
                self.after(0, lambda: self._on_bg_error("Ошибка сканирования", str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_scan_done(
        self, res: ScanResult, grouped: dict[str, list[ClassifiedItem]], items: list[ClassifiedItem]
    ) -> None:
        self._set_busy(False)
        self.last_scan = res
        self.last_grouped = grouped
        self.all_items = items
        self._refresh_disk_label()
        self._populate_tree()
        self._update_selected_label()
        self.detail_title.config(
            text=f"Готово: найдено {len(items)} объектов. Выделяйте строки мышью (с Ctrl или Shift)."
        )

    def save_html_report(self) -> None:
        if not self.last_scan or not self.last_grouped:
            messagebox.showinfo("Нет данных", "Сначала выполните сканирование диска.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML files", "*.html")],
            initialfile="report.html",
        )
        if path:
            export_html(path, self.last_scan, self.last_grouped)
            messagebox.showinfo("Сохранено", f"Отчёт сохранён:\n{path}")

    def _on_bg_error(self, title: str, err: str) -> None:
        self._set_busy(False)
        messagebox.showerror(title, err)

    def _populate_tree(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self.iid_to_item.clear()
        flt = self.filter_var.get()
        status_map = {SAFE: "Безопасно", CAUTION: "Проверить", KEEP: "Системное"}
        for item in self.all_items:
            if flt != "ALL" and item.safety != flt:
                continue
            iid = self.tree.insert(
                "",
                "end",
                values=(status_map[item.safety], fmt_size(item.size_bytes), item.category, item.path),
                tags=(item.safety,),
            )
            self.iid_to_item[iid] = item
        self._update_selected_label()

    def _get_selected_items(self) -> list[ClassifiedItem]:
        return [self.iid_to_item[iid] for iid in self.tree.selection() if iid in self.iid_to_item]

    def _on_tree_select(self, event: tk.Event) -> None:
        self._update_selected_label()
        sel = self.tree.selection()
        if not sel:
            return
        item = self.iid_to_item.get(sel[-1])
        if not item:
            return
        mode = "удалится напрямую" if item.safety == SAFE else "отправится в Корзину"
        self.detail_title.config(text=f"{item.category} ({fmt_size(item.size_bytes)}) — {item.explanation}")
        self.detail_hint.config(text=f"Совет: {item.action_hint} | При удалении: {mode}.")

    def select_all_safe(self) -> None:
        safe_iids = [iid for iid, item in self.iid_to_item.items() if item.safety == SAFE]
        self.tree.selection_set(safe_iids)
        self._update_selected_label()

    def clear_selection(self) -> None:
        self.tree.selection_remove(self.tree.selection())
        self._update_selected_label()

    def _update_selected_label(self) -> None:
        selected = self._get_selected_items()
        total = sum(x.size_bytes for x in selected)
        self.selected_label.config(
            text=f"Выбрано: {len(selected)} ({fmt_size(total)})  |  SAFE удаляются напрямую, остальные — в Корзину"
        )

    def open_in_explorer(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        item = self.iid_to_item.get(sel[0])
        if item and os.path.exists(item.path):
            subprocess.Popen(["explorer", "/select,", os.path.normpath(item.path)])

    def delete_selected(self) -> None:
        if self.is_busy:
            return
        selected = self._get_selected_items()
        if not selected:
            messagebox.showinfo("Ничего не выбрано", "Выделите файлы или папки в таблице (можно с Ctrl/Shift).")
            return

        direct = [x for x in selected if x.safety == SAFE]
        recycled = [x for x in selected if x.safety != SAFE]
        total = sum(x.size_bytes for x in selected)

        msg = (
            f"Выбрано объектов: {len(selected)} (всего {fmt_size(total)})\n"
            f"• Удалить напрямую (SAFE): {len(direct)}\n"
            f"• Отправить в Корзину (CAUTION / KEEP): {len(recycled)}\n\n"
            "Продолжить?"
        )
        if not messagebox.askyesno("Подтверждение удаления", msg):
            return

        self._set_busy(True)

        def worker() -> None:
            removed_paths: set[str] = set()
            errors: list[str] = []
            for item in selected:
                try:
                    delete_item(item)
                    removed_paths.add(item.path)
                except Exception as exc:
                    errors.append(f"{item.path}: {exc}")
            self.after(0, lambda: self._on_delete_done(removed_paths, errors))

        threading.Thread(target=worker, daemon=True).start()

    def _on_delete_done(self, removed_paths: set[str], errors: list[str]) -> None:
        self._set_busy(False)
        self.all_items = [x for x in self.all_items if x.path not in removed_paths]
        self._populate_tree()
        self._refresh_disk_label()
        if errors:
            messagebox.showwarning("Завершено с пропусками", "\n".join(errors[:10]))
        else:
            messagebox.showinfo("Готово", f"Успешно обработано объектов: {len(removed_paths)}")

    def _build_dups_tab(self) -> None:
        top = ttk.Frame(self.tab_dups)
        top.pack(fill="x", pady=(0, 6))

        ttk.Label(top, text="Папка:").pack(side="left", padx=(0, 4))
        default_dir = os.environ.get("USERPROFILE", "C:\\")
        self.dup_dir_var = tk.StringVar(value=default_dir)
        ttk.Entry(top, textvariable=self.dup_dir_var, width=42).pack(side="left", padx=(0, 6))
        ttk.Button(top, text="Обзор...", command=self._choose_dup_dir).pack(side="left", padx=(0, 10))

        ttk.Label(top, text="От (МБ):").pack(side="left", padx=(0, 4))
        self.dup_mb_var = tk.StringVar(value="10")
        ttk.Combobox(top, textvariable=self.dup_mb_var, values=["5", "10", "50", "100"], width=5, state="readonly").pack(
            side="left", padx=(0, 10)
        )
        ttk.Button(top, text="Найти дубликаты", command=self.start_dup_scan).pack(side="left")

        wrap = ttk.Frame(self.tab_dups)
        wrap.pack(fill="both", expand=True)

        cols = ("group", "size", "path")
        self.dup_tree = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="extended")
        self.dup_tree.heading("group", text="Группа")
        self.dup_tree.heading("size", text="Размер")
        self.dup_tree.heading("path", text="Путь к файлу (Ctrl/Shift + клик)")
        self.dup_tree.column("group", width=80, anchor="center", stretch=False)
        self.dup_tree.column("size", width=95, anchor="e", stretch=False)
        self.dup_tree.column("path", width=780, anchor="w", stretch=True)

        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.dup_tree.yview)
        self.dup_tree.configure(yscrollcommand=sb.set)
        self.dup_tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        btm = ttk.Frame(self.tab_dups)
        btm.pack(fill="x", pady=(6, 0))
        self.dup_status = ttk.Label(btm, text="Выберите папку для поиска точных дубликатов (по SHA-256).")
        self.dup_status.pack(side="left")
        ttk.Button(btm, text="Удалить выделенные в Корзину", command=self.delete_selected_dups).pack(side="right")
        ttk.Button(btm, text="Выделить лишние копии", command=self.select_extra_dups).pack(side="right", padx=(0, 6))

    def _choose_dup_dir(self) -> None:
        chosen = filedialog.askdirectory(initialdir=self.dup_dir_var.get())
        if chosen:
            self.dup_dir_var.set(os.path.normpath(chosen))

    def start_dup_scan(self) -> None:
        if self.is_busy:
            return
        folder = self.dup_dir_var.get()
        if not os.path.isdir(folder):
            messagebox.showwarning("Ошибка", "Укажите существующую папку.")
            return
        self._set_busy(True)
        self.dup_status.config(text="Ищу дубликаты...")
        min_mb = int(self.dup_mb_var.get())

        def worker() -> None:
            try:
                groups = find_duplicates(folder, min_mb=min_mb)
                self.after(0, lambda: self._on_dup_done(groups))
            except Exception as exc:
                self.after(0, lambda: self._on_bg_error("Ошибка поиска дубликатов", str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_dup_done(self, groups: list[list[ScanItem]]) -> None:
        self._set_busy(False)
        self.dup_groups = groups
        self.dup_tree.delete(*self.dup_tree.get_children())
        self.dup_iid_map.clear()
        wasted = 0
        for idx, grp in enumerate(groups, start=1):
            wasted += grp[0].size_bytes * (len(grp) - 1)
            for item in grp:
                iid = self.dup_tree.insert("", "end", values=(f"#{idx}", fmt_size(item.size_bytes), item.path))
                self.dup_iid_map[iid] = (idx, item)
        self.dup_status.config(text=f"Найдено групп: {len(groups)} (можно освободить {fmt_size(wasted)})")

    def select_extra_dups(self) -> None:
        seen_groups: set[int] = set()
        to_select = []
        for iid, (grp_idx, _) in self.dup_iid_map.items():
            if grp_idx not in seen_groups:
                seen_groups.add(grp_idx)
            else:
                to_select.append(iid)
        self.dup_tree.selection_set(to_select)

    def delete_selected_dups(self) -> None:
        if self.is_busy:
            return
        sel = [self.dup_iid_map[iid][1] for iid in self.dup_tree.selection() if iid in self.dup_iid_map]
        if not sel:
            messagebox.showinfo("Ничего не выбрано", "Выделите файлы для удаления в Корзину.")
            return
        total = sum(x.size_bytes for x in sel)
        if not messagebox.askyesno("Подтверждение", f"Отправить в Корзину {len(sel)} файлов ({fmt_size(total)})?"):
            return
        self._set_busy(True)

        def worker() -> None:
            removed = 0
            for item in sel:
                try:
                    send_to_recycle_bin(item.path)
                    removed += 1
                except Exception:
                    pass
            self.after(0, lambda: self._on_dup_delete_done(removed))

        threading.Thread(target=worker, daemon=True).start()

    def _on_dup_delete_done(self, removed: int) -> None:
        self._set_busy(False)
        self._refresh_disk_label()
        messagebox.showinfo("Готово", f"Отправлено в Корзину файлов: {removed}")
        self.start_dup_scan()

    def _build_win_tab(self) -> None:
        top = ttk.Frame(self.tab_win)
        top.pack(fill="x", pady=(0, 6))
        ttk.Label(top, text="Системный мусор Windows, битые записи реестра и неиспользуемые драйверы").pack(side="left")
        ttk.Button(top, text="Обновить анализ", command=self.refresh_win_tasks).pack(side="right")

        self.win_scroll = ScrollableFrame(self.tab_win)
        self.win_scroll.pack(fill="both", expand=True)

        details = ttk.LabelFrame(self.tab_win, text="Описание", padding=6)
        details.pack(fill="x", pady=6)
        self.win_desc = ttk.Label(details, text="Наведите или выберите задачу для просмотра подробностей.")
        self.win_desc.pack(anchor="w")

        btm = ttk.Frame(self.tab_win)
        btm.pack(fill="x")
        ttk.Button(btm, text="Снять все", command=lambda: self._set_all_vars(self.win_vars, False)).pack(side="left")
        ttk.Button(btm, text="Выбрать безопасные", command=self._select_non_admin_win).pack(side="left", padx=(6, 0))
        ttk.Button(btm, text="Очистить выбранное", command=self.run_selected_win_tasks).pack(side="right")

    def _set_all_vars(self, var_map: dict[str, tk.BooleanVar], val: bool) -> None:
        for v in var_map.values():
            v.set(val)

    def _select_non_admin_win(self) -> None:
        for t in self.win_tasks:
            if t.key in self.win_vars:
                self.win_vars[t.key].set(not t.needs_admin or self.admin)

    def refresh_win_tasks(self) -> None:
        def worker() -> None:
            tasks = get_win_clean_tasks()
            self.after(0, lambda: self._populate_win_list(tasks))

        threading.Thread(target=worker, daemon=True).start()

    def _populate_win_list(self, tasks: list[WinCleanTask]) -> None:
        self.win_tasks = tasks
        self.win_vars.clear()
        for w in self.win_scroll.inner.winfo_children():
            w.destroy()

        hdr = ttk.Frame(self.win_scroll.inner, padding=(4, 2))
        hdr.pack(fill="x")
        ttk.Label(hdr, text="Задача очистки", font=("Segoe UI", 9, "bold")).pack(side="left")
        ttk.Label(hdr, text="Права", width=10, anchor="center", font=("Segoe UI", 9, "bold")).pack(side="right")
        ttk.Label(hdr, text="Состояние", width=26, anchor="e", font=("Segoe UI", 9, "bold")).pack(side="right", padx=(0, 8))
        ttk.Separator(self.win_scroll.inner, orient="horizontal").pack(fill="x", pady=2)

        for t in tasks:
            var = tk.BooleanVar(value=False)
            self.win_vars[t.key] = var
            row = ttk.Frame(self.win_scroll.inner, padding=(4, 3))
            row.pack(fill="x")

            chk = ttk.Checkbutton(
                row,
                text=t.title,
                variable=var,
                command=lambda desc=t.description: self.win_desc.config(text=desc),
            )
            chk.pack(side="left", fill="x", expand=True)
            chk.bind("<Enter>", lambda e, desc=t.description: self.win_desc.config(text=desc))

            adm = "Админ" if t.needs_admin else "Обычные"
            ttk.Label(row, text=adm, width=10, anchor="center", foreground="#666666").pack(side="right")
            ttk.Label(row, text=t.status_text, width=26, anchor="e").pack(side="right", padx=(0, 8))

    def run_selected_win_tasks(self) -> None:
        if self.is_busy:
            return
        selected = [t for t in self.win_tasks if self.win_vars.get(t.key) and self.win_vars[t.key].get()]
        if not selected:
            messagebox.showinfo("Ничего не выбрано", "Отметьте задачи для очистки.")
            return
        if any(t.needs_admin for t in selected) and not self.admin:
            messagebox.showwarning("Нужны права администратора", "Для выбранных задач перезапустите утилиту от администратора.")
            return
        if not messagebox.askyesno("Подтверждение", f"Выполнить выбранные задачи очистки ({len(selected)})?"):
            return

        self._set_busy(True)

        def worker() -> None:
            logs = []
            for t in selected:
                try:
                    res = run_win_clean_task(t.key)
                    logs.append(f"• {t.title}: {res}")
                except Exception as exc:
                    logs.append(f"• {t.title}: ошибка ({exc})")
            self.after(0, lambda: self._on_win_done(logs))

        threading.Thread(target=worker, daemon=True).start()

    def _on_win_done(self, logs: list[str]) -> None:
        self._set_busy(False)
        self.refresh_win_tasks()
        self._refresh_disk_label()
        messagebox.showinfo("Результат очистки", "\n".join(logs))

    def _build_perf_tab(self) -> None:
        top = ttk.Frame(self.tab_perf)
        top.pack(fill="x", pady=(0, 6))
        ttk.Label(top, text="Реальные настройки Windows для снижения инпут-лага, фризов и повышения FPS").pack(side="left")
        ttk.Button(top, text="Обновить статусы", command=self.refresh_perf_tweaks).pack(side="right")

        self.perf_scroll = ScrollableFrame(self.tab_perf)
        self.perf_scroll.pack(fill="both", expand=True)

        details = ttk.LabelFrame(self.tab_perf, text="Описание настройки", padding=6)
        details.pack(fill="x", pady=6)
        self.perf_desc = ttk.Label(details, text="Наведите или выберите настройку для просмотра подробностей.")
        self.perf_desc.pack(anchor="w")

        btm = ttk.Frame(self.tab_perf)
        btm.pack(fill="x")
        ttk.Button(btm, text="Снять все", command=lambda: self._set_all_vars(self.perf_vars, False)).pack(side="left")
        ttk.Button(btm, text="Выбрать неприменённые", command=self._select_unapplied_tweaks).pack(side="left", padx=(6, 0))
        ttk.Button(btm, text="Создать точку восстановления", command=self.run_restore_point).pack(
            side="left", padx=(6, 0)
        )
        ttk.Button(btm, text="Применить выбранные", command=lambda: self.apply_selected_tweaks(True)).pack(side="right")
        ttk.Button(btm, text="Откатить выбранные", command=lambda: self.apply_selected_tweaks(False)).pack(
            side="right", padx=(0, 6)
        )

    def run_restore_point(self) -> None:
        if self.is_busy:
            return
        if not self.admin:
            messagebox.showwarning("Нужны права администратора", "Для создания точки восстановления запустите программу от администратора.")
            return
        self._set_busy(True)

        def worker() -> None:
            msg = create_restore_point()
            self.after(0, lambda: self._on_restore_done(msg))

        threading.Thread(target=worker, daemon=True).start()

    def _on_restore_done(self, msg: str) -> None:
        self._set_busy(False)
        messagebox.showinfo("Точка восстановления", msg)

    def _select_unapplied_tweaks(self) -> None:
        for t in self.perf_tweaks:
            if t.key in self.perf_vars:
                self.perf_vars[t.key].set(not t.is_applied)

    def refresh_perf_tweaks(self) -> None:
        def worker() -> None:
            tweaks = get_perf_tweaks()
            self.after(0, lambda: self._populate_perf_list(tweaks))

        threading.Thread(target=worker, daemon=True).start()

    def _populate_perf_list(self, tweaks: list[PerfTweak]) -> None:
        self.perf_tweaks = tweaks
        self.perf_vars.clear()
        for w in self.perf_scroll.inner.winfo_children():
            w.destroy()

        hdr = ttk.Frame(self.perf_scroll.inner, padding=(4, 2))
        hdr.pack(fill="x")
        ttk.Label(hdr, text="Настройка", font=("Segoe UI", 9, "bold")).pack(side="left")
        ttk.Label(hdr, text="Права", width=9, anchor="center", font=("Segoe UI", 9, "bold")).pack(side="right")
        ttk.Label(hdr, text="Текущее состояние", width=26, anchor="e", font=("Segoe UI", 9, "bold")).pack(side="right", padx=(0, 8))
        ttk.Label(hdr, text="Эффект", width=26, anchor="w", font=("Segoe UI", 9, "bold")).pack(side="right", padx=(0, 8))
        ttk.Separator(self.perf_scroll.inner, orient="horizontal").pack(fill="x", pady=2)

        for t in tweaks:
            var = tk.BooleanVar(value=False)
            self.perf_vars[t.key] = var
            row = ttk.Frame(self.perf_scroll.inner, padding=(4, 3))
            row.pack(fill="x")

            chk = ttk.Checkbutton(
                row,
                text=t.title,
                variable=var,
                command=lambda desc=t.description: self.perf_desc.config(text=desc),
            )
            chk.pack(side="left", fill="x", expand=True)
            chk.bind("<Enter>", lambda e, desc=t.description: self.perf_desc.config(text=desc))

            adm = "Админ" if t.needs_admin else "Обычные"
            st_color = "#006400" if t.is_applied else "#555555"
            ttk.Label(row, text=adm, width=9, anchor="center", foreground="#666666").pack(side="right")
            ttk.Label(row, text=t.status_text, width=26, anchor="e", foreground=st_color).pack(side="right", padx=(0, 8))
            ttk.Label(row, text=t.impact, width=26, anchor="w").pack(side="right", padx=(0, 8))

    def apply_selected_tweaks(self, enable: bool) -> None:
        if self.is_busy:
            return
        selected = [t for t in self.perf_tweaks if self.perf_vars.get(t.key) and self.perf_vars[t.key].get()]
        if not selected:
            messagebox.showinfo("Ничего не выбрано", "Отметьте настройки в списке.")
            return
        if any(t.needs_admin for t in selected) and not self.admin:
            messagebox.showwarning("Нужны права администратора", "Перезапустите утилиту от администратора для изменения системных настроек.")
            return

        self._set_busy(True)

        def worker() -> None:
            logs = []
            for t in selected:
                try:
                    res = apply_perf_tweak(t.key, enable)
                    logs.append(f"• {t.title}: {res}")
                except Exception as exc:
                    logs.append(f"• {t.title}: ошибка ({exc})")
            self.after(0, lambda: self._on_perf_done(logs))

        threading.Thread(target=worker, daemon=True).start()

    def _on_perf_done(self, logs: list[str]) -> None:
        self._set_busy(False)
        self.refresh_perf_tweaks()
        messagebox.showinfo("Готово", "\n".join(logs))


if __name__ == "__main__":
    app = DiskCleanerApp()
    app.mainloop()
