import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import stat
import subprocess

from classifier import KEEP, SAFE
from scanner import get_file_identity

FO_DELETE = 3
FOF_SILENT = 0x0004
FOF_NOCONFIRMATION = 0x0010
FOF_ALLOWUNDO = 0x0040
FOF_NOERRORUI = 0x0400
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
FILE_ATTRIBUTE_DIRECTORY = 0x0010
DELETE_ACCESS = 0x00010000
FILE_READ_ATTRIBUTES = 0x0080
FILE_SHARE_ALL = 0x00000007
OPEN_EXISTING = 3
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
FILE_DISPOSITION_INFO = 4
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class _FILE_DISPOSITION_INFO(ctypes.Structure):
    _fields_ = [("DeleteFile", wintypes.BOOL)]


if os.name == "nt":
    from scanner import BY_HANDLE_FILE_INFORMATION

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _k32.CreateFileW.restype = wintypes.HANDLE
    _k32.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(BY_HANDLE_FILE_INFORMATION)]
    _k32.GetFileInformationByHandle.restype = wintypes.BOOL
    _k32.SetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    _k32.SetFileInformationByHandle.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL
else:
    _k32 = None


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


@dataclass
class DeleteResult:
    path: str
    status: str
    deleted_count: int = 0
    skipped_count: int = 0
    error: str = ""


def _critical_protected_paths() -> set[str]:
    sys_drive = os.environ.get("SystemDrive", "C:").rstrip("\\") + "\\"
    windir = os.environ.get("WINDIR", os.path.join(sys_drive, "Windows"))
    pf = os.environ.get("ProgramFiles", os.path.join(sys_drive, "Program Files"))
    pf86 = os.environ.get("ProgramFiles(x86)", os.path.join(sys_drive, "Program Files (x86)"))
    pdata = os.environ.get("ProgramData", os.path.join(sys_drive, "ProgramData"))
    users = os.path.join(sys_drive, "Users")
    user_profile = os.environ.get("USERPROFILE", "")
    protected = {
        os.path.normpath(p).lower()
        for p in [sys_drive, windir, pf, pf86, pdata, users, user_profile]
        if p
    }
    return protected


def is_protected_path(path: str) -> bool:
    norm = os.path.normpath(path).lower()
    if len(norm) <= 3 and norm.endswith(":\\"):
        return True
    if norm in _critical_protected_paths():
        return True
    windir = os.path.normpath(os.environ.get("WINDIR", r"C:\Windows")).lower()
    win_temp = os.path.join(windir, "temp")
    if norm.startswith(windir + "\\") and norm != win_temp and not norm.startswith(win_temp + "\\"):
        return True
    for env_key in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(env_key, "")
        if base:
            base_norm = os.path.normpath(base).lower()
            if norm == base_norm or norm.startswith(base_norm + "\\"):
                return True
    return False


def send_to_recycle_bin(path: str) -> None:
    norm = os.path.normpath(path)
    op = SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = norm + "\0\0"
    op.pTo = None
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    op.fAnyOperationsAborted = False
    op.hNameMappings = None
    op.lpszProgressTitle = None
    res = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    if res != 0:
        raise OSError(f"SHFileOperationW вернул код ошибки {res}")
    if op.fAnyOperationsAborted:
        raise OSError("Операция удаления в Корзину была отменена")
    if os.path.lexists(norm):
        raise OSError("Объект остался на диске после отправки в Корзину")


def _on_rm_error(func, path, exc_info):
    try:
        os.chmod(path, stat.S_IWRITE)
    except OSError:
        pass
    func(path)


def is_root_recycle_bin(path: str) -> bool:
    norm = os.path.normpath(path)
    return len(norm) == 15 and norm[1:3] == ":\\" and norm[3:].lower() == "$recycle.bin"


def _is_temp_dir(path: str) -> bool:
    norm = os.path.normpath(path).lower()
    user_temp = os.path.normpath(os.environ.get("TEMP", "")).lower()
    win_temp = os.path.normpath(os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Temp")).lower()
    return norm in {user_temp, win_temp} or norm.endswith("\\appdata\\local\\temp")


def is_reparse_point_path(path: str) -> bool:
    try:
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT) or os.path.islink(path)
    except OSError:
        return True


def _safe_rmtree(dir_path: str, expected_dir_id: str | None = None) -> None:
    if is_reparse_point_path(dir_path):
        raise OSError("Обнаружен reparse point / symlink при удалении каталога")
    root_id = get_file_identity(dir_path)
    if not root_id:
        raise OSError(f"Не удалось получить File ID каталога: {dir_path}")
    if expected_dir_id and root_id != expected_dir_id:
        raise OSError("Идентификатор каталога изменился перед удалением")

    dir_ids: dict[str, str] = {dir_path: root_id}
    post_order: list[str] = []
    stack: list[tuple[str, bool]] = [(dir_path, False)]
    while stack:
        curr, visited = stack.pop()
        if visited:
            post_order.append(curr)
            continue
        if is_reparse_point_path(curr):
            raise OSError(f"Пропущен вложенный reparse point / symlink: {curr}")
        actual_curr_id = get_file_identity(curr)
        if not actual_curr_id:
            raise OSError(f"Не удалось получить File ID каталога: {curr}")
        if curr in dir_ids and actual_curr_id != dir_ids[curr]:
            raise OSError(f"Идентификатор каталога изменился перед обходом: {curr}")
        dir_ids[curr] = actual_curr_id
        stack.append((curr, True))
        with os.scandir(curr) as it:
            for entry in it:
                if is_reparse_point_path(entry.path):
                    raise OSError(f"Обнаружен вложенный reparse point / symlink: {entry.path}")
                entry_id = get_file_identity(entry.path)
                if not entry_id:
                    raise OSError(f"Не удалось получить File ID объекта: {entry.path}")
                if entry.is_dir(follow_symlinks=False):
                    dir_ids[entry.path] = entry_id
                    stack.append((entry.path, False))
                else:
                    _delete_file_by_handle(entry.path, entry_id)

    for d in post_order:
        if is_reparse_point_path(d):
            raise OSError(f"Обнаружен reparse point при удалении каталога: {d}")
        actual_id = get_file_identity(d)
        if not actual_id or actual_id != dir_ids.get(d):
            raise OSError(f"Идентификатор каталога изменился перед удалением: {d}")
        os.rmdir(d)


def _clear_temp_contents(path: str, permanent: bool) -> DeleteResult:
    deleted = 0
    skipped = 0
    last_err = ""
    try:
        entries = list(os.scandir(path))
    except OSError as exc:
        return DeleteResult(path=path, status="error", error=str(exc))

    for entry in entries:
        try:
            if is_reparse_point_path(entry.path):
                skipped += 1
                last_err = "reparse point / symlink пропущен"
                continue
            entry_id = get_file_identity(entry.path)
            if not entry_id:
                skipped += 1
                last_err = "не удалось получить идентификатор объекта"
                continue
            if not permanent:
                if get_file_identity(entry.path) != entry_id:
                    skipped += 1
                    last_err = "объект изменился перед отправкой в Корзину"
                    continue
                send_to_recycle_bin(entry.path)
                deleted += 1
            elif entry.is_dir(follow_symlinks=False):
                _safe_rmtree(entry.path, expected_dir_id=entry_id)
                deleted += 1
            else:
                _delete_file_by_handle(entry.path, entry_id)
                deleted += 1
        except OSError as exc:
            skipped += 1
            last_err = str(exc)

    if skipped > 0 and deleted > 0:
        status = "partial"
    elif skipped > 0 and deleted == 0:
        status = "skipped"
    else:
        status = "deleted" if permanent else "recycled"
    return DeleteResult(path=path, status=status, deleted_count=deleted, skipped_count=skipped, error=last_err)


def _delete_file_by_handle(norm: str, expected_file_id: str | None) -> None:
    if os.name != "nt" or _k32 is None:
        os.remove(norm)
        return
    handle = _k32.CreateFileW(
        norm,
        DELETE_ACCESS | FILE_READ_ATTRIBUTES,
        FILE_SHARE_ALL,
        None,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == INVALID_HANDLE_VALUE or handle is None:
        err = ctypes.get_last_error()
        if err == 5:
            try:
                os.chmod(norm, stat.S_IWRITE)
            except OSError:
                pass
            handle = _k32.CreateFileW(
                norm,
                DELETE_ACCESS | FILE_READ_ATTRIBUTES,
                FILE_SHARE_ALL,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        if handle == INVALID_HANDLE_VALUE or handle is None:
            raise OSError(f"Не удалось открыть дескриптор файла (WinError {ctypes.get_last_error()})")

    try:
        info = BY_HANDLE_FILE_INFORMATION()
        if not _k32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise OSError(f"GetFileInformationByHandle failed ({ctypes.get_last_error()})")
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
            raise OSError("Объект является символической ссылкой / reparse point")
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY:
            raise OSError("Ожидался файл, но дескриптор указывает на каталог")
        if expected_file_id:
            fid = (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow)
            actual_id = f"{int(info.dwVolumeSerialNumber)}:{fid}"
            if actual_id != expected_file_id:
                raise OSError("Идентификатор файла изменился непосредственно перед удалением")
        disp = _FILE_DISPOSITION_INFO(DeleteFile=True)
        if not _k32.SetFileInformationByHandle(
            handle, FILE_DISPOSITION_INFO, ctypes.byref(disp), ctypes.sizeof(disp)
        ):
            raise OSError(f"SetFileInformationByHandle failed ({ctypes.get_last_error()})")
    finally:
        _k32.CloseHandle(handle)


def delete_path(
    path: str,
    safety: str,
    permanent: bool = False,
    allow_dir_delete: bool = False,
    expected_kind: str | None = None,
    expected_file_id: str | None = None,
    require_file_id: bool = False,
) -> DeleteResult:
    norm = os.path.normpath(path)
    if safety == KEEP:
        return DeleteResult(path=norm, status="blocked", error="Объекты уровня KEEP защищены от удаления.")

    if not os.path.lexists(norm):
        return DeleteResult(path=norm, status="missing", error="Объект не найден на диске.")

    if expected_kind == "file" and os.path.isdir(norm):
        return DeleteResult(path=norm, status="blocked", error="Тип объекта изменился (ожидался файл, найден каталог).")
    if expected_kind == "dir" and os.path.isfile(norm):
        return DeleteResult(path=norm, status="blocked", error="Тип объекта изменился (ожидался каталог, найден файл).")

    if is_root_recycle_bin(norm):
        drive_letter = norm[0].upper()
        res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                f"Clear-RecycleBin -DriveLetter {drive_letter} -Force",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )
        if res.returncode != 0:
            return DeleteResult(path=norm, status="error", error=(res.stderr or res.stdout).strip())
        return DeleteResult(path=norm, status="deleted", deleted_count=1)

    if is_protected_path(norm):
        return DeleteResult(path=norm, status="blocked", error="Защищённый системный каталог или корень диска.")

    if is_reparse_point_path(norm):
        return DeleteResult(path=norm, status="blocked", error="Удаление символических ссылок/junction запрещено.")

    if require_file_id and not expected_file_id:
        return DeleteResult(
            path=norm,
            status="blocked",
            error="Идентификатор объекта отсутствует: проверка подмены невозможна.",
        )

    if expected_file_id:
        current_id = get_file_identity(norm)
        if not current_id or current_id != expected_file_id:
            return DeleteResult(
                path=norm,
                status="blocked",
                error="Идентификатор объекта изменился после сканирования (возможна подмена объекта).",
            )

    if _is_temp_dir(norm) and os.path.isdir(norm):
        return _clear_temp_contents(norm, permanent=permanent)

    if os.path.isdir(norm) and not allow_dir_delete:
        return DeleteResult(path=norm, status="blocked", error="Удаление каталога требует явного согласия.")

    if not permanent:
        try:
            send_to_recycle_bin(norm)
            return DeleteResult(path=norm, status="recycled", deleted_count=1)
        except OSError as exc:
            return DeleteResult(path=norm, status="error", error=str(exc))

    try:
        if os.path.isfile(norm):
            _delete_file_by_handle(norm, expected_file_id)
            if os.path.lexists(norm):
                return DeleteResult(path=norm, status="error", error="Файл остался на диске после удаления.")
            return DeleteResult(path=norm, status="deleted", deleted_count=1)
        if os.path.isdir(norm):
            _safe_rmtree(norm, expected_dir_id=expected_file_id)
            if os.path.lexists(norm):
                return DeleteResult(path=norm, status="error", error="Каталог остался на диске после удаления.")
            return DeleteResult(path=norm, status="deleted", deleted_count=1)
    except OSError as exc:
        return DeleteResult(path=norm, status="error", error=str(exc))

    return DeleteResult(path=norm, status="skipped", error="Неподдерживаемый тип объекта.")
