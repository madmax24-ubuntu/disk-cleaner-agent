import ctypes
from ctypes import wintypes
import os
import shutil
import stat
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import messagebox, ttk

from classifier import CAUTION, KEEP, SAFE, ClassifiedItem, classify_results
from scanner import ScanResult, get_disk_usage, scan_drive
from win_tweaks import (
    PerfTweak,
    WinCleanTask,
    apply_perf_tweak,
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


class DiskCleanerApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.admin = is_admin()
        role = "Администратор" if self.admin else "Обычный пользователь"
        self.title(f"Disk Cleaner & Windows Optimizer ({role})")
        self.geometry("1040x680")
        self.minsize(880, 560)

        style = ttk.Style(self)
        for theme in ("vista", "winnative", "xpnative", "default"):
            if theme in style.theme_names():
                style.theme_use(theme)
                break
        style.configure("Treeview", rowheight=22, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))

        self.all_items: list[ClassifiedItem] = []
        self.checked_paths: set[str] = set()
        self.iid_to_item: dict[str, ClassifiedItem] = {}
        self.current_filter: str = "ALL"

        self.win_tasks: list[WinCleanTask] = []
        self.win_checked: set[str] = set()
        self.win_iid_map: dict[str, WinCleanTask] = {}

        self.perf_tweaks: list[PerfTweak] = []
        self.perf_checked: set[str] = set()
        self.perf_iid_map: dict[str, PerfTweak] = {}

        self.is_busy = False

        self._build_header()
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        self.tab_disk = ttk.Frame(self.notebook, padding=8)
        self.tab_win = ttk.Frame(self.notebook, padding=8)
        self.tab_perf = ttk.Frame(self.notebook, padding=8)

        self.notebook.add(self.tab_disk, text="Анализ и очистка диска")
        self.notebook.add(self.tab_win, text="Мусор Windows и драйверы")
        self.notebook.add(self.tab_perf, text="Оптимизация FPS и инпут-лага")

        self._build_disk_tab()
        self._build_win_tab()
        self._build_perf_tab()

        self._refresh_disk_label()
        self.after(200, self.refresh_win_tasks)
        self.after(300, self.refresh_perf_tweaks)

    def _build_header(self) -> None:
        hdr = ttk.Frame(self, padding=(8, 6))
        hdr.pack(fill="x")

        status_txt = "Права: Администратор" if self.admin else "Права: Обычный пользователь (часть настроек требует прав администратора)"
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
        ttk.Checkbutton(top, text="Пропустить C:\\Windows (быстрее)", variable=self.skip_win_var).pack(
            side="left", padx=(0, 10)
        )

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

        cols = ("chk", "status", "size", "category", "path")
        self.tree = ttk.Treeview(tbl_wrap, columns=cols, show="headings", selectmode="browse")
        self.tree.heading("chk", text="Выбор")
        self.tree.heading("status", text="Уровень")
        self.tree.heading("size", text="Размер")
        self.tree.heading("category", text="Категория")
        self.tree.heading("path", text="Путь")

        self.tree.column("chk", width=50, anchor="center", stretch=False)
        self.tree.column("status", width=110, anchor="w", stretch=False)
        self.tree.column("size", width=85, anchor="e", stretch=False)
        self.tree.column("category", width=180, anchor="w", stretch=False)
        self.tree.column("path", width=540, anchor="w", stretch=True)

        self.tree.tag_configure(SAFE, foreground="#006400")
        self.tree.tag_configure(CAUTION, foreground="#9a5b00")
        self.tree.tag_configure(KEEP, foreground="#9b0000")

        sb = ttk.Scrollbar(tbl_wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        self.tree.bind("<ButtonRelease-1>", self._on_tree_click)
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

        def worker() -> None:
            try:
                res: ScanResult = scan_drive(drive=drive, min_file_mb=500, min_dir_mb=500, skip_windows=skip_win)
                grouped = classify_results(res)
                items = grouped[SAFE] + grouped[CAUTION] + grouped[KEEP]
                self.after(0, lambda: self._on_scan_done(items))
            except Exception as exc:
                self.after(0, lambda: self._on_bg_error("Ошибка сканирования", str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_scan_done(self, items: list[ClassifiedItem]) -> None:
        self._set_busy(False)
        self.all_items = items
        self.checked_paths.clear()
        self._refresh_disk_label()
        self._populate_tree()
        self._update_selected_label()
        self.detail_title.config(text=f"Готово: найдено {len(items)} объектов. Кликните по строке для выбора.")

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
            chk = "☑" if item.path in self.checked_paths else "☐"
            iid = self.tree.insert(
                "",
                "end",
                values=(chk, status_map[item.safety], fmt_size(item.size_bytes), item.category, item.path),
                tags=(item.safety,),
            )
            self.iid_to_item[iid] = item

    def _on_tree_click(self, event: tk.Event) -> None:
        if self.tree.identify("region", event.x, event.y) != "cell":
            return
        iid = self.tree.identify_row(event.y)
        if not iid or iid not in self.iid_to_item:
            return
        item = self.iid_to_item[iid]
        if item.path in self.checked_paths:
            self.checked_paths.remove(item.path)
            chk = "☐"
        else:
            self.checked_paths.add(item.path)
            chk = "☑"
        vals = list(self.tree.item(iid, "values"))
        vals[0] = chk
        self.tree.item(iid, values=vals)
        self._update_selected_label()

    def _on_tree_select(self, event: tk.Event) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        item = self.iid_to_item.get(sel[0])
        if not item:
            return
        mode = "удалится напрямую" if item.safety == SAFE else "отправится в Корзину"
        self.detail_title.config(text=f"{item.category} ({fmt_size(item.size_bytes)}) — {item.explanation}")
        self.detail_hint.config(text=f"Совет: {item.action_hint} | При удалении: {mode}.")

    def select_all_safe(self) -> None:
        for item in self.all_items:
            if item.safety == SAFE:
                self.checked_paths.add(item.path)
        self._populate_tree()
        self._update_selected_label()

    def clear_selection(self) -> None:
        self.checked_paths.clear()
        self._populate_tree()
        self._update_selected_label()

    def _update_selected_label(self) -> None:
        selected = [x for x in self.all_items if x.path in self.checked_paths]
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
        selected = [x for x in self.all_items if x.path in self.checked_paths]
        if not selected:
            messagebox.showinfo("Ничего не выбрано", "Отметьте файлы или папки для удаления.")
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
        self.checked_paths -= removed_paths
        self._populate_tree()
        self._update_selected_label()
        self._refresh_disk_label()
        if errors:
            messagebox.showwarning("Завершено с пропусками", "\n".join(errors[:10]))
        else:
            messagebox.showinfo("Готово", f"Успешно обработано объектов: {len(removed_paths)}")

    def _build_win_tab(self) -> None:
        top = ttk.Frame(self.tab_win)
        top.pack(fill="x", pady=(0, 6))
        ttk.Label(top, text="Системный мусор Windows, битые записи реестра и неиспользуемые драйверы").pack(side="left")
        ttk.Button(top, text="Обновить анализ", command=self.refresh_win_tasks).pack(side="right")

        wrap = ttk.Frame(self.tab_win)
        wrap.pack(fill="both", expand=True)

        cols = ("chk", "title", "status", "admin")
        self.win_tree = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="browse")
        self.win_tree.heading("chk", text="Выбор")
        self.win_tree.heading("title", text="Задача очистки")
        self.win_tree.heading("status", text="Состояние")
        self.win_tree.heading("admin", text="Права")

        self.win_tree.column("chk", width=50, anchor="center", stretch=False)
        self.win_tree.column("title", width=420, anchor="w", stretch=True)
        self.win_tree.column("status", width=260, anchor="w", stretch=False)
        self.win_tree.column("admin", width=110, anchor="center", stretch=False)

        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.win_tree.yview)
        self.win_tree.configure(yscrollcommand=sb.set)
        self.win_tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        self.win_tree.bind("<ButtonRelease-1>", self._on_win_click)
        self.win_tree.bind("<<TreeviewSelect>>", self._on_win_select)

        details = ttk.LabelFrame(self.tab_win, text="Описание", padding=6)
        details.pack(fill="x", pady=6)
        self.win_desc = ttk.Label(details, text="Выберите строку для просмотра описания.")
        self.win_desc.pack(anchor="w")

        btm = ttk.Frame(self.tab_win)
        btm.pack(fill="x")
        ttk.Button(btm, text="Очистить выбранное", command=self.run_selected_win_tasks).pack(side="right")

    def refresh_win_tasks(self) -> None:
        def worker() -> None:
            tasks = get_win_clean_tasks()
            self.after(0, lambda: self._populate_win_tree(tasks))

        threading.Thread(target=worker, daemon=True).start()

    def _populate_win_tree(self, tasks: list[WinCleanTask]) -> None:
        self.win_tasks = tasks
        self.win_tree.delete(*self.win_tree.get_children())
        self.win_iid_map.clear()
        for t in tasks:
            chk = "☑" if t.key in self.win_checked else "☐"
            adm = "Админ" if t.needs_admin else "Обычные"
            iid = self.win_tree.insert("", "end", values=(chk, t.title, t.status_text, adm))
            self.win_iid_map[iid] = t

    def _on_win_click(self, event: tk.Event) -> None:
        if self.win_tree.identify("region", event.x, event.y) != "cell":
            return
        iid = self.win_tree.identify_row(event.y)
        if not iid or iid not in self.win_iid_map:
            return
        t = self.win_iid_map[iid]
        if t.key in self.win_checked:
            self.win_checked.remove(t.key)
            chk = "☐"
        else:
            self.win_checked.add(t.key)
            chk = "☑"
        vals = list(self.win_tree.item(iid, "values"))
        vals[0] = chk
        self.win_tree.item(iid, values=vals)

    def _on_win_select(self, event: tk.Event) -> None:
        sel = self.win_tree.selection()
        if not sel:
            return
        t = self.win_iid_map.get(sel[0])
        if t:
            self.win_desc.config(text=t.description)

    def run_selected_win_tasks(self) -> None:
        if self.is_busy:
            return
        selected = [t for t in self.win_tasks if t.key in self.win_checked]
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
        self.win_checked.clear()
        self.refresh_win_tasks()
        self._refresh_disk_label()
        messagebox.showinfo("Результат очистки", "\n".join(logs))

    def _build_perf_tab(self) -> None:
        top = ttk.Frame(self.tab_perf)
        top.pack(fill="x", pady=(0, 6))
        ttk.Label(top, text="Реальные настройки Windows для снижения инпут-лага, фризов и повышения FPS").pack(side="left")
        ttk.Button(top, text="Обновить статусы", command=self.refresh_perf_tweaks).pack(side="right")

        wrap = ttk.Frame(self.tab_perf)
        wrap.pack(fill="both", expand=True)

        cols = ("chk", "title", "impact", "status", "admin")
        self.perf_tree = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="browse")
        self.perf_tree.heading("chk", text="Выбор")
        self.perf_tree.heading("title", text="Настройка")
        self.perf_tree.heading("impact", text="Эффект")
        self.perf_tree.heading("status", text="Текущее состояние")
        self.perf_tree.heading("admin", text="Права")

        self.perf_tree.column("chk", width=50, anchor="center", stretch=False)
        self.perf_tree.column("title", width=360, anchor="w", stretch=True)
        self.perf_tree.column("impact", width=190, anchor="w", stretch=False)
        self.perf_tree.column("status", width=190, anchor="w", stretch=False)
        self.perf_tree.column("admin", width=90, anchor="center", stretch=False)

        self.perf_tree.tag_configure("applied", foreground="#006400")
        self.perf_tree.tag_configure("default", foreground="#333333")

        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.perf_tree.yview)
        self.perf_tree.configure(yscrollcommand=sb.set)
        self.perf_tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        self.perf_tree.bind("<ButtonRelease-1>", self._on_perf_click)
        self.perf_tree.bind("<<TreeviewSelect>>", self._on_perf_select)

        details = ttk.LabelFrame(self.tab_perf, text="Описание настройки", padding=6)
        details.pack(fill="x", pady=6)
        self.perf_desc = ttk.Label(details, text="Выберите настройку для просмотра подробностей.")
        self.perf_desc.pack(anchor="w")

        btm = ttk.Frame(self.tab_perf)
        btm.pack(fill="x")
        ttk.Button(btm, text="Применить выбранные", command=lambda: self.apply_selected_tweaks(True)).pack(side="right")
        ttk.Button(btm, text="Откатить выбранные", command=lambda: self.apply_selected_tweaks(False)).pack(
            side="right", padx=(0, 6)
        )

    def refresh_perf_tweaks(self) -> None:
        def worker() -> None:
            tweaks = get_perf_tweaks()
            self.after(0, lambda: self._populate_perf_tree(tweaks))

        threading.Thread(target=worker, daemon=True).start()

    def _populate_perf_tree(self, tweaks: list[PerfTweak]) -> None:
        self.perf_tweaks = tweaks
        self.perf_tree.delete(*self.perf_tree.get_children())
        self.perf_iid_map.clear()
        for t in tweaks:
            chk = "☑" if t.key in self.perf_checked else "☐"
            adm = "Админ" if t.needs_admin else "Обычные"
            tag = "applied" if t.is_applied else "default"
            iid = self.perf_tree.insert("", "end", values=(chk, t.title, t.impact, t.status_text, adm), tags=(tag,))
            self.perf_iid_map[iid] = t

    def _on_perf_click(self, event: tk.Event) -> None:
        if self.perf_tree.identify("region", event.x, event.y) != "cell":
            return
        iid = self.perf_tree.identify_row(event.y)
        if not iid or iid not in self.perf_iid_map:
            return
        t = self.perf_iid_map[iid]
        if t.key in self.perf_checked:
            self.perf_checked.remove(t.key)
            chk = "☐"
        else:
            self.perf_checked.add(t.key)
            chk = "☑"
        vals = list(self.perf_tree.item(iid, "values"))
        vals[0] = chk
        self.perf_tree.item(iid, values=vals)

    def _on_perf_select(self, event: tk.Event) -> None:
        sel = self.perf_tree.selection()
        if not sel:
            return
        t = self.perf_iid_map.get(sel[0])
        if t:
            self.perf_desc.config(text=t.description)

    def apply_selected_tweaks(self, enable: bool) -> None:
        if self.is_busy:
            return
        selected = [t for t in self.perf_tweaks if t.key in self.perf_checked]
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
        self.perf_checked.clear()
        self.refresh_perf_tweaks()
        messagebox.showinfo("Готово", "\n".join(logs))


if __name__ == "__main__":
    app = DiskCleanerApp()
    app.mainloop()
