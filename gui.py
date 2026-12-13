import ctypes
from ctypes import wintypes
import os
import shutil
import stat
import subprocess
import threading
import tkinter as tk
from tkinter import messagebox, ttk

from classifier import CAUTION, KEEP, SAFE, ClassifiedItem, classify_results
from scanner import ScanResult, get_disk_usage, scan_drive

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
        self.title("Disk Cleaner Agent")
        self.geometry("1080x700")
        self.minsize(900, 580)
        self.configure(bg="#0f172a")

        self.all_items: list[ClassifiedItem] = []
        self.checked_paths: set[str] = set()
        self.iid_to_item: dict[str, ClassifiedItem] = {}
        self.current_filter: str = "ALL"
        self.is_busy: bool = False

        self._setup_styles()
        self._build_ui()
        self._refresh_disk_label()

    def _setup_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background="#0f172a")
        style.configure("Card.TFrame", background="#1e293b")
        style.configure("TLabel", background="#0f172a", foreground="#e2e8f0", font=("Segoe UI", 10))
        style.configure("Card.TLabel", background="#1e293b", foreground="#e2e8f0", font=("Segoe UI", 10))
        style.configure("Muted.TLabel", background="#1e293b", foreground="#94a3b8", font=("Segoe UI", 9))
        style.configure("Title.TLabel", background="#0f172a", foreground="#f8fafc", font=("Segoe UI", 14, "bold"))
        style.configure("TCheckbutton", background="#0f172a", foreground="#e2e8f0", font=("Segoe UI", 10))
        style.configure(
            "Treeview",
            background="#1e293b",
            foreground="#e2e8f0",
            fieldbackground="#1e293b",
            rowheight=28,
            font=("Segoe UI", 10),
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading",
            background="#0b1220",
            foreground="#cbd5e1",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
        )
        style.map("Treeview", background=[("selected", "#2563eb")], foreground=[("selected", "#ffffff")])

    def _build_ui(self) -> None:
        top = ttk.Frame(self, padding=(16, 12))
        top.pack(fill="x")

        ttk.Label(top, text="Disk Cleaner Agent", style="Title.TLabel").pack(side="left")

        controls = ttk.Frame(top)
        controls.pack(side="right")

        ttk.Label(controls, text="Диск:").pack(side="left", padx=(0, 6))
        self.drive_var = tk.StringVar(value=get_available_drives()[0])
        self.drive_combo = ttk.Combobox(
            controls, textvariable=self.drive_var, values=get_available_drives(), width=6, state="readonly"
        )
        self.drive_combo.pack(side="left", padx=(0, 12))
        self.drive_combo.bind("<<ComboboxSelected>>", lambda e: self._refresh_disk_label())

        self.skip_win_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(controls, text="Пропустить Windows (быстрее)", variable=self.skip_win_var).pack(
            side="left", padx=(0, 12)
        )

        self.scan_btn = tk.Button(
            controls,
            text="Сканировать",
            command=self.start_scan,
            bg="#2563eb",
            fg="#ffffff",
            activebackground="#1d4ed8",
            activeforeground="#ffffff",
            relief="flat",
            padx=14,
            pady=5,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
        )
        self.scan_btn.pack(side="left")

        info_bar = ttk.Frame(self, padding=(16, 0, 16, 8))
        info_bar.pack(fill="x")

        self.disk_label = ttk.Label(info_bar, text="")
        self.disk_label.pack(side="left")

        self.progress = ttk.Progressbar(info_bar, mode="indeterminate", length=180)
        self.progress.pack(side="right")

        filter_bar = ttk.Frame(self, padding=(16, 4))
        filter_bar.pack(fill="x")

        self.filter_buttons: dict[str, tk.Button] = {}
        for key, label in [
            ("ALL", "Все"),
            (SAFE, "🟢 Безопасно"),
            (CAUTION, "🟡 Проверить"),
            (KEEP, "🔴 Системное"),
        ]:
            btn = tk.Button(
                filter_bar,
                text=label,
                command=lambda k=key: self.set_filter(k),
                bg="#2563eb" if key == "ALL" else "#1e293b",
                fg="#ffffff",
                relief="flat",
                padx=12,
                pady=4,
                font=("Segoe UI", 9, "bold"),
                cursor="hand2",
            )
            btn.pack(side="left", padx=(0, 6))
            self.filter_buttons[key] = btn

        tk.Button(
            filter_bar,
            text="Снять выделение",
            command=self.clear_selection,
            bg="#334155",
            fg="#e2e8f0",
            relief="flat",
            padx=10,
            pady=4,
            font=("Segoe UI", 9),
            cursor="hand2",
        ).pack(side="right")

        tk.Button(
            filter_bar,
            text="Выбрать все 🟢 SAFE",
            command=self.select_all_safe,
            bg="#15803d",
            fg="#ffffff",
            relief="flat",
            padx=10,
            pady=4,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
        ).pack(side="right", padx=(0, 6))

        table_frame = ttk.Frame(self, padding=(16, 6))
        table_frame.pack(fill="both", expand=True)

        cols = ("chk", "status", "size", "category", "path")
        self.tree = ttk.Treeview(table_frame, columns=cols, show="headings", selectmode="browse")
        self.tree.heading("chk", text="Выбор")
        self.tree.heading("status", text="Статус")
        self.tree.heading("size", text="Размер")
        self.tree.heading("category", text="Категория")
        self.tree.heading("path", text="Путь")

        self.tree.column("chk", width=55, anchor="center", stretch=False)
        self.tree.column("status", width=130, anchor="w", stretch=False)
        self.tree.column("size", width=95, anchor="e", stretch=False)
        self.tree.column("category", width=190, anchor="w", stretch=False)
        self.tree.column("path", width=560, anchor="w", stretch=True)

        self.tree.tag_configure(SAFE, foreground="#4ade80")
        self.tree.tag_configure(CAUTION, foreground="#fbbf24")
        self.tree.tag_configure(KEEP, foreground="#f87171")

        sb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        self.tree.bind("<ButtonRelease-1>", self._on_tree_click)
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)

        details = ttk.Frame(self, style="Card.TFrame", padding=(14, 10))
        details.pack(fill="x", padx=16, pady=(0, 8))

        self.detail_title = ttk.Label(
            details, text="Нажмите «Сканировать», чтобы найти крупные файлы и папки.", style="Card.TLabel"
        )
        self.detail_title.pack(anchor="w")

        self.detail_hint = ttk.Label(details, text="", style="Muted.TLabel")
        self.detail_hint.pack(anchor="w", pady=(2, 0))

        bottom = ttk.Frame(self, padding=(16, 6, 16, 14))
        bottom.pack(fill="x")

        self.selected_label = ttk.Label(
            bottom, text="Выбрано: 0 (0.0 МБ)  |  🟢 SAFE удаляются напрямую · 🟡/🔴 отправляются в Корзину"
        )
        self.selected_label.pack(side="left")

        self.delete_btn = tk.Button(
            bottom,
            text="Удалить выбранное",
            command=self.delete_selected,
            bg="#dc2626",
            fg="#ffffff",
            activebackground="#b91c1c",
            activeforeground="#ffffff",
            relief="flat",
            padx=16,
            pady=6,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
        )
        self.delete_btn.pack(side="right")

        self.open_btn = tk.Button(
            bottom,
            text="Открыть в Проводнике",
            command=self.open_in_explorer,
            bg="#334155",
            fg="#ffffff",
            relief="flat",
            padx=12,
            pady=6,
            font=("Segoe UI", 9),
            cursor="hand2",
        )
        self.open_btn.pack(side="right", padx=(0, 8))

    def _refresh_disk_label(self) -> None:
        drive = self.drive_var.get()
        total, used, free = get_disk_usage(drive)
        self.disk_label.config(
            text=f"Диск {drive}  —  Всего: {fmt_size(total)}  |  Занято: {fmt_size(used)}  |  Свободно: {fmt_size(free)}"
        )

    def start_scan(self) -> None:
        if self.is_busy:
            return
        self.is_busy = True
        self.scan_btn.config(state="disabled")
        self.delete_btn.config(state="disabled")
        self.progress.start(12)
        self.detail_title.config(text="Сканирую диск... Это займёт около 20–30 секунд.")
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
                self.after(0, lambda: self._on_scan_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_scan_done(self, items: list[ClassifiedItem]) -> None:
        self.progress.stop()
        self.is_busy = False
        self.scan_btn.config(state="normal")
        self.delete_btn.config(state="normal")
        self.all_items = items
        self.checked_paths.clear()
        self._refresh_disk_label()
        self._populate_tree()
        self._update_selected_label()
        self.detail_title.config(text=f"Готово: найдено {len(items)} объектов. Кликните по строке для выбора.")

    def _on_scan_error(self, err: str) -> None:
        self.progress.stop()
        self.is_busy = False
        self.scan_btn.config(state="normal")
        self.delete_btn.config(state="normal")
        messagebox.showerror("Ошибка сканирования", err)

    def set_filter(self, key: str) -> None:
        self.current_filter = key
        for k, btn in self.filter_buttons.items():
            btn.config(bg="#2563eb" if k == key else "#1e293b")
        self._populate_tree()

    def _populate_tree(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self.iid_to_item.clear()
        status_map = {
            SAFE: "🟢 Безопасно",
            CAUTION: "🟡 Проверить",
            KEEP: "🔴 Системное",
        }
        for item in self.all_items:
            if self.current_filter != "ALL" and item.safety != self.current_filter:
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
        region = self.tree.identify("region", event.x, event.y)
        if region != "cell":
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
        self.detail_hint.config(text=f"Совет: {item.action_hint}  |  При удалении: {mode}.")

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
            text=f"Выбрано: {len(selected)} ({fmt_size(total)})  |  🟢 SAFE удаляются напрямую · 🟡/🔴 отправляются в Корзину"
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
            f"• Будет удалено напрямую (🟢 SAFE): {len(direct)}\n"
            f"• Будет отправлено в Корзину (🟡/🔴): {len(recycled)}\n\n"
            "Продолжить?"
        )
        if not messagebox.askyesno("Подтверждение удаления", msg):
            return

        self.is_busy = True
        self.scan_btn.config(state="disabled")
        self.delete_btn.config(state="disabled")
        self.progress.start(12)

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
        self.progress.stop()
        self.is_busy = False
        self.scan_btn.config(state="normal")
        self.delete_btn.config(state="normal")
        self.all_items = [x for x in self.all_items if x.path not in removed_paths]
        self.checked_paths -= removed_paths
        self._populate_tree()
        self._update_selected_label()
        self._refresh_disk_label()
        if errors:
            messagebox.showwarning("Завершено с пропусками", "\n".join(errors[:10]))
        else:
            messagebox.showinfo("Готово", f"Успешно обработано объектов: {len(removed_paths)}")


if __name__ == "__main__":
    app = DiskCleanerApp()
    app.mainloop()
