import ctypes
import datetime
import os
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from agent import export_html
from classifier import CAUTION, KEEP, SAFE, ClassifiedItem, classify_results
from deleter import DeleteResult, delete_path
from scanner import ScanItem, ScanResult, find_duplicates, get_disk_usage, scan_drive
from win_tweaks import (
    PerfTweak,
    WinCleanTask,
    apply_perf_tweak,
    apply_security_tweak,
    create_restore_point,
    get_perf_tweaks,
    get_security_tweaks,
    get_win_clean_tasks,
    is_admin,
    run_win_clean_task,
)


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
        self.dup_keep_paths: set[str] = set()
        self.dup_iid_map: dict[str, tuple[int, ScanItem]] = {}

        self.win_tasks: list[WinCleanTask] = []
        self.win_vars: dict[str, tk.BooleanVar] = {}

        self.perf_tweaks: list[PerfTweak] = []
        self.perf_vars: dict[str, tk.BooleanVar] = {}

        self.sec_tweaks: list[PerfTweak] = []
        self.sec_vars: dict[str, tk.BooleanVar] = {}

        self.is_busy = False

        self._build_header()
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        self.tab_disk = ttk.Frame(self.notebook, padding=8)
        self.tab_dups = ttk.Frame(self.notebook, padding=8)
        self.tab_win = ttk.Frame(self.notebook, padding=8)
        self.tab_perf = ttk.Frame(self.notebook, padding=8)
        self.tab_sec = ttk.Frame(self.notebook, padding=8)

        self.notebook.add(self.tab_disk, text="Анализ и очистка диска")
        self.notebook.add(self.tab_dups, text="Поиск дубликатов")
        self.notebook.add(self.tab_win, text="Мусор Windows и драйверы")
        self.notebook.add(self.tab_perf, text="Оптимизация FPS и инпут-лага")
        self.notebook.add(self.tab_sec, text="Безопасность и система")

        self._build_disk_tab()
        self._build_dups_tab()
        self._build_win_tab()
        self._build_perf_tab()
        self._build_sec_tab()

        self._refresh_disk_label()
        self.after(200, self.refresh_win_tasks)
        self.after(300, self.refresh_perf_tweaks)
        self.after(400, self.refresh_sec_tweaks)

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
            btm, text="Выбрано: 0 (0.0 МБ)  |  По умолчанию — в Корзину · KEEP защищены"
        )
        self.selected_label.pack(side="left")

        self.perm_delete_btn = ttk.Button(
            btm, text="Удалить безвозвратно", command=lambda: self.delete_selected(permanent=True)
        )
        self.perm_delete_btn.pack(side="right")
        self.delete_btn = ttk.Button(
            btm, text="Отправить в Корзину", command=lambda: self.delete_selected(permanent=False)
        )
        self.delete_btn.pack(side="right", padx=(0, 6))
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
        skipped_note = f" Пропущено каталогов: {len(res.skipped_dirs)}." if res.skipped_dirs else ""
        self.detail_title.config(
            text=f"Готово: найдено {len(items)} объектов.{skipped_note} Выделяйте строки мышью (с Ctrl или Shift)."
        )
        if res.skipped_dirs:
            sample = "; ".join(f"{p} ({r})" for p, r in res.skipped_dirs[:3])
            self.detail_hint.config(text=f"Примеры пропущенных каталогов: {sample}")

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
        mode = "удаление заблокировано (KEEP)" if item.safety == KEEP else "по умолчанию в Корзину"
        self.detail_title.config(text=f"{item.category} ({fmt_size(item.size_bytes)}) — {item.explanation}")
        self.detail_hint.config(text=f"Совет: {item.action_hint} | Режим: {mode}.")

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
            text=f"Выбрано: {len(selected)} ({fmt_size(total)})  |  По умолчанию — в Корзину · KEEP защищены"
        )

    def open_in_explorer(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        item = self.iid_to_item.get(sel[0])
        if item and os.path.exists(item.path):
            subprocess.Popen(["explorer", "/select,", os.path.normpath(item.path)])

    def delete_selected(self, permanent: bool = False) -> None:
        if self.is_busy:
            return
        selected = self._get_selected_items()
        if not selected:
            messagebox.showinfo("Ничего не выбрано", "Выделите файлы или папки в таблице (можно с Ctrl/Shift).")
            return

        keep_items = [x for x in selected if x.safety == KEEP]
        allowed = [x for x in selected if x.safety != KEEP]
        if not allowed:
            messagebox.showwarning("Защита KEEP", "Выбранные объекты уровня KEEP защищены и не подлежат удалению.")
            return

        dirs = [x for x in allowed if x.kind == "dir"]
        total = sum(x.size_bytes for x in allowed)
        action_name = "УДАЛИТЬ БЕЗВОЗВРАТНО" if permanent else "Отправить в Корзину"

        msg = f"{action_name}: {len(allowed)} объектов (всего {fmt_size(total)})\n"
        if keep_items:
            msg += f"• Пропущено KEEP (защищено): {len(keep_items)}\n"
        if dirs:
            msg += f"• ВНИМАНИЕ: среди выбранного {len(dirs)} каталогов (удаляются вместе с содержимым, кроме Temp).\n"
        msg += "\nПродолжить?"

        if not messagebox.askyesno("Подтверждение удаления", msg):
            return
        if permanent and not messagebox.askyesno(
            "Повторное подтверждение",
            "Безвозвратное удаление невозможно отменить через Корзину. Точно удалить навсегда?",
        ):
            return

        self._set_busy(True)

        def worker() -> None:
            removed_paths: set[str] = set()
            report_lines: list[str] = []
            for item in allowed:
                res: DeleteResult = delete_path(
                    item.path,
                    item.safety,
                    permanent=permanent,
                    allow_dir_delete=(item.kind == "dir"),
                )
                if res.status in {"recycled", "deleted"}:
                    removed_paths.add(item.path)
                    report_lines.append(f"OK [{res.status}]: {item.path}")
                elif res.status == "partial":
                    report_lines.append(
                        f"Частично (удалено {res.deleted_count}, пропущено {res.skipped_count}): {item.path}"
                    )
                else:
                    report_lines.append(f"Ошибка [{res.status}]: {item.path} — {res.error}")
            self.after(0, lambda: self._on_delete_done(removed_paths, report_lines))

        threading.Thread(target=worker, daemon=True).start()

    def _on_delete_done(self, removed_paths: set[str], report_lines: list[str]) -> None:
        self._set_busy(False)
        self.all_items = [x for x in self.all_items if x.path not in removed_paths]
        self._populate_tree()
        self._refresh_disk_label()
        summary = "\n".join(report_lines[:15])
        if len(report_lines) > 15:
            summary += f"\n... и ещё {len(report_lines) - 15}"
        messagebox.showinfo("Результат операции", summary or "Готово.")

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

        cols = ("group", "keep", "size", "mtime", "path")
        self.dup_tree = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="extended")
        self.dup_tree.heading("group", text="Группа")
        self.dup_tree.heading("keep", text="Пометка")
        self.dup_tree.heading("size", text="Размер")
        self.dup_tree.heading("mtime", text="Изменён")
        self.dup_tree.heading("path", text="Путь к файлу (Ctrl/Shift + клик)")
        self.dup_tree.column("group", width=65, anchor="center", stretch=False)
        self.dup_tree.column("keep", width=95, anchor="center", stretch=False)
        self.dup_tree.column("size", width=85, anchor="e", stretch=False)
        self.dup_tree.column("mtime", width=120, anchor="center", stretch=False)
        self.dup_tree.column("path", width=600, anchor="w", stretch=True)

        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.dup_tree.yview)
        self.dup_tree.configure(yscrollcommand=sb.set)
        self.dup_tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        btm = ttk.Frame(self.tab_dups)
        btm.pack(fill="x", pady=(6, 0))
        self.dup_status = ttk.Label(btm, text="Выберите папку для поиска точных дубликатов (по SHA-256).")
        self.dup_status.pack(side="left")
        ttk.Button(btm, text="Удалить выделенные в Корзину", command=self.delete_selected_dups).pack(side="right")
        ttk.Button(btm, text="Оставить выбранный (переключить)", command=self.toggle_keep_dup).pack(
            side="right", padx=(0, 6)
        )
        ttk.Button(btm, text="Выделить копии (оставить старые)", command=lambda: self.select_extra_dups(keep_oldest=True)).pack(
            side="right", padx=(0, 6)
        )
        ttk.Button(btm, text="Выделить копии (оставить новые)", command=lambda: self.select_extra_dups(keep_oldest=False)).pack(
            side="right", padx=(0, 6)
        )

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

        skipped: list[tuple[str, str]] = []

        def worker() -> None:
            try:
                groups = find_duplicates(folder, min_mb=min_mb, skipped_dirs=skipped)
                self.after(0, lambda: self._on_dup_done(groups, skipped))
            except Exception as exc:
                self.after(0, lambda: self._on_bg_error("Ошибка поиска дубликатов", str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_dup_done(self, groups: list[list[ScanItem]], skipped: list[tuple[str, str]]) -> None:
        self._set_busy(False)
        self.dup_groups = groups
        self.dup_keep_paths: set[str] = set()
        self.dup_tree.delete(*self.dup_tree.get_children())
        self.dup_iid_map.clear()
        wasted = 0
        for idx, grp in enumerate(groups, start=1):
            wasted += grp[0].size_bytes * (len(grp) - 1)
            for item in grp:
                mtime_str = "-"
                if item.details and item.details.isdigit():
                    mtime_str = datetime.datetime.fromtimestamp(int(item.details)).strftime("%Y-%m-%d %H:%M")
                iid = self.dup_tree.insert("", "end", values=(f"#{idx}", "Не выбрано", fmt_size(item.size_bytes), mtime_str, item.path))
                self.dup_iid_map[iid] = (idx, item)
        skip_txt = f" | Пропущено папок: {len(skipped)}" if skipped else ""
        self.dup_status.config(text=f"Найдено групп: {len(groups)} (потенциально {fmt_size(wasted)}){skip_txt}")

    def toggle_keep_dup(self) -> None:
        sel = self.dup_tree.selection()
        if not sel:
            return
        for iid in sel:
            grp_idx, item = self.dup_iid_map[iid]
            for other_iid, (o_grp, o_item) in self.dup_iid_map.items():
                if o_grp == grp_idx:
                    vals = list(self.dup_tree.item(other_iid, "values"))
                    if other_iid == iid:
                        self.dup_keep_paths.add(o_item.path)
                        vals[1] = "ОСТАВИТЬ"
                    else:
                        self.dup_keep_paths.discard(o_item.path)
                        vals[1] = "Копия"
                    self.dup_tree.item(other_iid, values=vals)
        to_select = [
            iid for iid, (_, item) in self.dup_iid_map.items() if item.path not in self.dup_keep_paths
        ]
        self.dup_tree.selection_set(to_select)

    def select_extra_dups(self, keep_oldest: bool = True) -> None:
        by_group: dict[int, list[tuple[str, ScanItem]]] = {}
        for iid, (grp_idx, item) in self.dup_iid_map.items():
            by_group.setdefault(grp_idx, []).append((iid, item))

        self.dup_keep_paths.clear()
        to_select = []
        for grp_idx, pairs in by_group.items():
            sorted_pairs = sorted(
                pairs,
                key=lambda x: int(x[1].details) if x[1].details.isdigit() else 0,
                reverse=not keep_oldest,
            )
            keep_iid, keep_item = sorted_pairs[0]
            self.dup_keep_paths.add(keep_item.path)
            for iid, item in pairs:
                vals = list(self.dup_tree.item(iid, "values"))
                vals[1] = "ОСТАВИТЬ" if iid == keep_iid else "Копия"
                self.dup_tree.item(iid, values=vals)
                if iid != keep_iid:
                    to_select.append(iid)
        self.dup_tree.selection_set(to_select)

    def delete_selected_dups(self) -> None:
        if self.is_busy:
            return
        raw_sel = [self.dup_iid_map[iid] for iid in self.dup_tree.selection() if iid in self.dup_iid_map]
        sel_pairs = [(grp_idx, item) for grp_idx, item in raw_sel if item.path not in self.dup_keep_paths]
        protected_count = len(raw_sel) - len(sel_pairs)
        if not sel_pairs:
            msg = (
                "Все выделенные файлы отмечены как «ОСТАВИТЬ»."
                if protected_count > 0
                else "Выделите файлы для удаления в Корзину."
            )
            messagebox.showinfo("Ничего не выбрано", msg)
            return

        group_totals: dict[int, int] = {}
        for grp_idx, _ in self.dup_iid_map.values():
            group_totals[grp_idx] = group_totals.get(grp_idx, 0) + 1
        selected_per_group: dict[int, int] = {}
        for grp_idx, _ in sel_pairs:
            selected_per_group[grp_idx] = selected_per_group.get(grp_idx, 0) + 1
        full_groups = [f"#{g}" for g, cnt in selected_per_group.items() if cnt >= group_totals.get(g, 0)]
        if full_groups:
            messagebox.showwarning(
                "Защита от потери всех копий",
                f"В группах {', '.join(full_groups)} выделены все файлы без сохранения хотя бы одной копии.\n"
                "Отметьте нужный оригинал кнопкой «Оставить выбранный» или снимите выделение с одной копии.",
            )
            return

        sel = [item for _, item in sel_pairs]
        total = sum(x.size_bytes for x in sel)
        skip_note = f"\n• Пропущено (помечены ОСТАВИТЬ): {protected_count}" if protected_count > 0 else ""
        if not messagebox.askyesno("Подтверждение", f"Отправить в Корзину {len(sel)} файлов ({fmt_size(total)})?{skip_note}"):
            return
        self._set_busy(True)

        def worker() -> None:
            results: list[str] = []
            for item in sel:
                res = delete_path(item.path, CAUTION, permanent=False, allow_dir_delete=False)
                if res.status == "recycled":
                    results.append(f"OK (в Корзину): {item.path}")
                else:
                    results.append(f"Ошибка [{res.status}]: {item.path} — {res.error}")
            self.after(0, lambda: self._on_dup_delete_done(results))

        threading.Thread(target=worker, daemon=True).start()

    def _on_dup_delete_done(self, results: list[str]) -> None:
        self._set_busy(False)
        self._refresh_disk_label()
        summary = "\n".join(results[:15])
        if len(results) > 15:
            summary += f"\n... и ещё {len(results) - 15}"
        messagebox.showinfo("Результат отправки в Корзину", summary or "Готово.")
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

    def _build_sec_tab(self) -> None:
        top = ttk.Frame(self.tab_sec)
        top.pack(fill="x", pady=(0, 6))
        ttk.Label(
            top,
            text="Управление системной защитой Windows (Defender, Брандмауэр, UAC) — только по явному выбору",
        ).pack(side="left")
        ttk.Button(top, text="Обновить статусы", command=self.refresh_sec_tweaks).pack(side="right")

        self.sec_scroll = ScrollableFrame(self.tab_sec)
        self.sec_scroll.pack(fill="both", expand=True)

        details = ttk.LabelFrame(self.tab_sec, text="Описание", padding=6)
        details.pack(fill="x", pady=6)
        self.sec_desc = ttk.Label(details, text="Выберите или наведите на пункт для просмотра подробностей.")
        self.sec_desc.pack(anchor="w")

        btm = ttk.Frame(self.tab_sec)
        btm.pack(fill="x")
        ttk.Button(btm, text="Снять все", command=lambda: self._set_all_vars(self.sec_vars, False)).pack(side="left")
        ttk.Button(btm, text="Отключить выбранное", command=lambda: self.apply_selected_sec(True)).pack(side="right")
        ttk.Button(btm, text="Включить обратно", command=lambda: self.apply_selected_sec(False)).pack(
            side="right", padx=(0, 6)
        )

    def refresh_sec_tweaks(self) -> None:
        def worker() -> None:
            tweaks = get_security_tweaks()
            self.after(0, lambda: self._populate_sec_list(tweaks))

        threading.Thread(target=worker, daemon=True).start()

    def _populate_sec_list(self, tweaks: list[PerfTweak]) -> None:
        self.sec_tweaks = tweaks
        self.sec_vars.clear()
        for w in self.sec_scroll.inner.winfo_children():
            w.destroy()

        hdr = ttk.Frame(self.sec_scroll.inner, padding=(4, 2))
        hdr.pack(fill="x")
        ttk.Label(hdr, text="Компонент Windows", font=("Segoe UI", 9, "bold")).pack(side="left")
        ttk.Label(hdr, text="Права", width=9, anchor="center", font=("Segoe UI", 9, "bold")).pack(side="right")
        ttk.Label(hdr, text="Текущее состояние", width=32, anchor="e", font=("Segoe UI", 9, "bold")).pack(
            side="right", padx=(0, 8)
        )
        ttk.Separator(self.sec_scroll.inner, orient="horizontal").pack(fill="x", pady=2)

        for t in tweaks:
            var = tk.BooleanVar(value=False)
            self.sec_vars[t.key] = var
            row = ttk.Frame(self.sec_scroll.inner, padding=(4, 3))
            row.pack(fill="x")

            chk = ttk.Checkbutton(
                row,
                text=t.title,
                variable=var,
                command=lambda desc=t.description: self.sec_desc.config(text=desc),
            )
            chk.pack(side="left", fill="x", expand=True)
            chk.bind("<Enter>", lambda e, desc=t.description: self.sec_desc.config(text=desc))

            st_color = "#9a5b00" if t.is_applied else "#006400"
            ttk.Label(row, text="Админ", width=9, anchor="center", foreground="#666666").pack(side="right")
            ttk.Label(row, text=t.status_text, width=32, anchor="e", foreground=st_color).pack(side="right", padx=(0, 8))

    def apply_selected_sec(self, disable_feature: bool) -> None:
        if self.is_busy:
            return
        selected = [t for t in self.sec_tweaks if self.sec_vars.get(t.key) and self.sec_vars[t.key].get()]
        if not selected:
            messagebox.showinfo("Ничего не выбрано", "Отметьте нужные пункты.")
            return
        if not self.admin:
            messagebox.showwarning("Нужны права администратора", "Перезапустите утилиту от администратора.")
            return
        action = "ОТКЛЮЧИТЬ" if disable_feature else "ВКЛЮЧИТЬ обратно"
        if not messagebox.askyesno(
            "Подтверждение",
            f"Вы уверены, что хотите {action} выбранные компоненты ({len(selected)})?",
        ):
            return

        self._set_busy(True)

        def worker() -> None:
            logs = []
            for t in selected:
                try:
                    res = apply_security_tweak(t.key, disable_feature)
                    logs.append(f"• {t.title}: {res}")
                except Exception as exc:
                    logs.append(f"• {t.title}: ошибка ({exc})")
            self.after(0, lambda: self._on_sec_done(logs))

        threading.Thread(target=worker, daemon=True).start()

    def _on_sec_done(self, logs: list[str]) -> None:
        self._set_busy(False)
        self.refresh_sec_tweaks()
        messagebox.showinfo("Готово", "\n".join(logs))


if __name__ == "__main__":
    app = DiskCleanerApp()
    app.mainloop()
