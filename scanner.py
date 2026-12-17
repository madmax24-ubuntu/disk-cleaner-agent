import ctypes
from ctypes import wintypes
import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
FILE_ATTRIBUTE_SPARSE_FILE = 0x0200
INVALID_FILE_SIZE = 0xFFFFFFFF
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
FILE_READ_ATTRIBUTES = 0x0080
FILE_SHARE_ALL = 0x00000007
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000


class BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", wintypes.DWORD),
        ("ftCreationTime", wintypes.FILETIME),
        ("ftLastAccessTime", wintypes.FILETIME),
        ("ftLastWriteTime", wintypes.FILETIME),
        ("dwVolumeSerialNumber", wintypes.DWORD),
        ("nFileSizeHigh", wintypes.DWORD),
        ("nFileSizeLow", wintypes.DWORD),
        ("nNumberOfLinks", wintypes.DWORD),
        ("nFileIndexHigh", wintypes.DWORD),
        ("nFileIndexLow", wintypes.DWORD),
    ]


if os.name == "nt":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.GetCompressedFileSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    _kernel32.GetCompressedFileSizeW.restype = wintypes.DWORD
    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(BY_HANDLE_FILE_INFORMATION)]
    _kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
else:
    _kernel32 = None


@dataclass
class ScanItem:
    path: str
    size_bytes: int
    kind: str
    label: str = ""
    details: str = ""
    file_id: str = ""


@dataclass
class ScanResult:
    drive: str
    total_bytes: int
    used_bytes: int
    free_bytes: int
    root_dirs: list[ScanItem] = field(default_factory=list)
    user_dirs: list[ScanItem] = field(default_factory=list)
    known_targets: list[ScanItem] = field(default_factory=list)
    large_files: list[ScanItem] = field(default_factory=list)
    dev_artifacts: list[ScanItem] = field(default_factory=list)
    skipped_dirs: list[tuple[str, str]] = field(default_factory=list)


def is_reparse_point_path(path: str) -> bool:
    try:
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
            return True
        return os.path.islink(path)
    except OSError:
        return True


def is_reparse_point(entry: os.DirEntry) -> bool:
    try:
        st = entry.stat(follow_symlinks=False)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT) or entry.is_symlink()
    except OSError:
        return True


def get_file_identity(path: str) -> str:
    if os.name != "nt" or _kernel32 is None:
        try:
            st = os.lstat(path)
            return f"{st.st_dev}:{st.st_ino}"
        except OSError:
            return ""
    handle = _kernel32.CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_ALL,
        None,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == INVALID_HANDLE_VALUE or handle is None:
        return ""
    try:
        info = BY_HANDLE_FILE_INFORMATION()
        if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            return ""
        file_index = (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow)
        return f"{int(info.dwVolumeSerialNumber)}:{file_index}"
    finally:
        _kernel32.CloseHandle(handle)


def get_allocated_size(path: str, fallback_size: int) -> int:
    if os.name != "nt" or _kernel32 is None:
        return fallback_size
    try:
        high = wintypes.DWORD(0)
        ctypes.set_last_error(0)
        low = _kernel32.GetCompressedFileSizeW(path, ctypes.byref(high))
        err = ctypes.get_last_error()
        if low == INVALID_FILE_SIZE and err != 0:
            return fallback_size
        return (int(high.value) << 32) | int(low)
    except Exception:
        return fallback_size


def dir_size_and_scan(
    root: str,
    min_file_bytes: int,
    large_files: list[ScanItem],
    dev_artifacts: list[ScanItem] | None = None,
    collect_dev: bool = False,
    dir_cache: dict[str, int] | None = None,
    skipped_dirs: list[tuple[str, str]] | None = None,
) -> int:
    if is_reparse_point_path(root):
        if skipped_dirs is not None:
            skipped_dirs.append((root, "reparse point / symlink"))
        return 0

    key = os.path.normpath(root).lower()
    if dir_cache is not None and key in dir_cache:
        return dir_cache[key]

    total = 0
    dev_names = {"node_modules", ".venv", "venv", "__pycache__", "target"}
    post_stack: list[tuple[str, int]] = []
    stack: list[tuple[str, bool]] = [(root, False)]

    while stack:
        current, visited = stack.pop()
        curr_key = os.path.normpath(current).lower()
        if visited:
            sub_total = post_stack.pop()[1]
            if dir_cache is not None:
                dir_cache[curr_key] = sub_total
            if post_stack:
                parent_path, parent_sum = post_stack[-1]
                post_stack[-1] = (parent_path, parent_sum + sub_total)
            else:
                total = sub_total
            continue

        if dir_cache is not None and curr_key in dir_cache:
            cached = dir_cache[curr_key]
            if post_stack:
                parent_path, parent_sum = post_stack[-1]
                post_stack[-1] = (parent_path, parent_sum + cached)
            else:
                total = cached
            continue

        post_stack.append((current, 0))
        stack.append((current, True))

        local_files_sum = 0
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            sz = st.st_size
                            attrs = getattr(st, "st_file_attributes", 0)
                            if entry.name.lower().endswith(".vhdx") or (attrs & FILE_ATTRIBUTE_SPARSE_FILE):
                                sz = get_allocated_size(entry.path, sz)
                            local_files_sum += sz
                            if sz >= min_file_bytes:
                                large_files.append(
                                    ScanItem(path=entry.path, size_bytes=sz, kind="file", file_id=get_file_identity(entry.path))
                                )
                        elif entry.is_dir(follow_symlinks=False):
                            if is_reparse_point(entry):
                                if skipped_dirs is not None:
                                    skipped_dirs.append((entry.path, "reparse point / symlink"))
                                continue
                            if collect_dev and dev_artifacts is not None and entry.name in dev_names:
                                sub_sz = dir_size_and_scan(
                                    entry.path, min_file_bytes, large_files, None, False, dir_cache, skipped_dirs
                                )
                                local_files_sum += sub_sz
                                if sub_sz >= 200 * 1024 * 1024:
                                    dev_artifacts.append(
                                        ScanItem(
                                            path=entry.path,
                                            size_bytes=sub_sz,
                                            kind="dir",
                                            label=entry.name,
                                            file_id=get_file_identity(entry.path),
                                        )
                                    )
                            else:
                                stack.append((entry.path, False))
                    except OSError as exc:
                        if skipped_dirs is not None:
                            skipped_dirs.append((entry.path, str(exc)))
                        continue
        except OSError as exc:
            if skipped_dirs is not None:
                skipped_dirs.append((current, str(exc)))

        parent_path, parent_sum = post_stack[-1]
        post_stack[-1] = (parent_path, parent_sum + local_files_sum)

    return total


def get_disk_usage(drive: str) -> tuple[int, int, int]:
    total = ctypes.c_ulonglong(0)
    free = ctypes.c_ulonglong(0)
    ctypes.windll.kernel32.GetDiskFreeSpaceExW(
        ctypes.c_wchar_p(drive), None, ctypes.pointer(total), ctypes.pointer(free)
    )
    used = total.value - free.value
    return total.value, used, free.value


def get_recycle_bin_size(drive: str = "C:\\") -> int:
    total = 0
    rb = Path(f"{drive}$Recycle.Bin")
    if rb.exists() and not is_reparse_point_path(str(rb)):
        total = dir_size_and_scan(str(rb), 10**15, [])
    return total


def scan_drive(
    drive: str = "C:\\",
    min_file_mb: int = 500,
    min_dir_mb: int = 500,
    skip_windows: bool = False,
) -> ScanResult:
    if not drive.endswith("\\"):
        drive = drive + "\\"

    total_b, used_b, free_b = get_disk_usage(drive)
    result = ScanResult(
        drive=drive,
        total_bytes=total_b,
        used_bytes=used_b,
        free_bytes=free_b,
    )

    min_file_bytes = min_file_mb * 1024 * 1024
    min_dir_bytes = min_dir_mb * 1024 * 1024
    large_files: list[ScanItem] = []
    dev_artifacts: list[ScanItem] = []
    dir_cache: dict[str, int] = {}
    skipped_dirs: list[tuple[str, str]] = []

    windir = os.environ.get("WINDIR", os.path.join(drive, "Windows"))
    win_name = os.path.basename(os.path.normpath(windir)).lower()
    sys_drive = os.environ.get("SystemDrive", "C:").lower()
    is_sys_drive = drive[0:2].lower() == sys_drive
    pdata = os.environ.get("ProgramData", os.path.join(drive, "ProgramData"))

    try:
        with os.scandir(drive) as it:
            for entry in it:
                try:
                    if entry.is_file(follow_symlinks=False):
                        st = entry.stat(follow_symlinks=False)
                        sz = st.st_size
                        attrs = getattr(st, "st_file_attributes", 0)
                        if entry.name.lower().endswith(".vhdx") or (attrs & FILE_ATTRIBUTE_SPARSE_FILE):
                            sz = get_allocated_size(entry.path, sz)
                        if sz >= min_file_bytes:
                            large_files.append(
                                ScanItem(path=entry.path, size_bytes=sz, kind="file", file_id=get_file_identity(entry.path))
                            )
                    elif entry.is_dir(follow_symlinks=False):
                        if is_reparse_point(entry):
                            skipped_dirs.append((entry.path, "reparse point / symlink"))
                            continue
                        if skip_windows and is_sys_drive and entry.name.lower() == win_name:
                            continue
                        collect_dev = entry.name.lower() in {"users", "projects", "dev", "work"}
                        sz = dir_size_and_scan(
                            entry.path, min_file_bytes, large_files, dev_artifacts, collect_dev, dir_cache, skipped_dirs
                        )
                        if sz >= min_dir_bytes:
                            result.root_dirs.append(
                                ScanItem(path=entry.path, size_bytes=sz, kind="dir", file_id=get_file_identity(entry.path))
                            )
                except OSError as exc:
                    skipped_dirs.append((entry.path, str(exc)))
                    continue
    except OSError as exc:
        skipped_dirs.append((drive, str(exc)))

    user_profile = os.environ.get("USERPROFILE", "")
    local_appdata = os.environ.get("LOCALAPPDATA", "")
    roaming_appdata = os.environ.get("APPDATA", "")

    known_paths: list[tuple[str, str]] = []
    if is_sys_drive:
        known_paths = [
            (os.environ.get("TEMP", ""), "user_temp"),
            (os.path.join(windir, "Temp"), "win_temp"),
            (os.path.join(windir, "SoftwareDistribution", "Download"), "win_update"),
            (os.path.join(drive, "$GetCurrent"), "win_upgrade"),
            (os.path.join(drive, "Windows.old"), "win_old"),
            (os.path.join(pdata, "Package Cache"), "pkg_cache"),
            (os.path.join(local_appdata, "npm-cache"), "npm_cache"),
            (os.path.join(roaming_appdata, "npm-cache"), "npm_cache"),
            (os.path.join(local_appdata, "pip", "cache"), "pip_cache"),
            (os.path.join(local_appdata, "uv", "cache"), "uv_cache"),
            (os.path.join(user_profile, ".cache"), "dot_cache"),
            (os.path.join(user_profile, ".nuget", "packages"), "nuget_cache"),
            (os.path.join(local_appdata, "NuGet", "v3-cache"), "nuget_cache"),
            (os.path.join(local_appdata, "Docker"), "docker"),
            (os.path.join(local_appdata, "wsl"), "wsl"),
            (os.path.join(local_appdata, "CapCut"), "capcut"),
            (os.path.join(local_appdata, "ms-playwright"), "playwright"),
            (os.path.join(roaming_appdata, "Code"), "vscode_data"),
            (os.path.join(user_profile, ".git"), "home_git"),
        ]

    for p, tag in known_paths:
        if p and os.path.exists(p) and not is_reparse_point_path(p):
            sz = dir_size_and_scan(p, 10**15, [], None, False, dir_cache, skipped_dirs)
            if sz >= 50 * 1024 * 1024:
                result.known_targets.append(
                    ScanItem(path=p, size_bytes=sz, kind="dir", label=tag, file_id=get_file_identity(p))
                )

    rb_key = os.path.normpath(f"{drive}$Recycle.Bin").lower()
    rb_size = dir_cache.get(rb_key)
    if rb_size is None:
        rb_size = get_recycle_bin_size(drive)
    if rb_size >= 50 * 1024 * 1024:
        result.known_targets.append(
            ScanItem(path=f"{drive}$Recycle.Bin", size_bytes=rb_size, kind="dir", label="recycle_bin")
        )

    if is_sys_drive and user_profile and os.path.exists(user_profile) and not is_reparse_point_path(user_profile):
        try:
            with os.scandir(user_profile) as it:
                for entry in it:
                    if entry.is_dir(follow_symlinks=False) and not is_reparse_point(entry):
                        sz = dir_size_and_scan(entry.path, 10**15, [], None, False, dir_cache, skipped_dirs)
                        if sz >= min_dir_bytes:
                            result.user_dirs.append(
                                ScanItem(path=entry.path, size_bytes=sz, kind="dir", file_id=get_file_identity(entry.path))
                            )
        except OSError as exc:
            skipped_dirs.append((user_profile, str(exc)))

    seen_files: dict[str, ScanItem] = {}
    for f in large_files:
        seen_files[os.path.normpath(f.path).lower()] = f

    seen_dev: dict[str, ScanItem] = {}
    for d in dev_artifacts:
        seen_dev[os.path.normpath(d.path).lower()] = d

    seen_skipped: dict[str, str] = {}
    for sp, reason in skipped_dirs:
        seen_skipped[os.path.normpath(sp).lower()] = reason

    result.root_dirs.sort(key=lambda x: x.size_bytes, reverse=True)
    result.user_dirs.sort(key=lambda x: x.size_bytes, reverse=True)
    result.known_targets.sort(key=lambda x: x.size_bytes, reverse=True)
    result.large_files = sorted(seen_files.values(), key=lambda x: x.size_bytes, reverse=True)
    result.dev_artifacts = sorted(seen_dev.values(), key=lambda x: x.size_bytes, reverse=True)
    result.skipped_dirs = sorted(seen_skipped.items(), key=lambda x: x[0])
    return result


def _file_hash(path: str, partial: bool = False) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        if partial:
            h.update(f.read(65536))
        else:
            while chunk := f.read(1024 * 1024):
                h.update(chunk)
    return h.hexdigest()


def _is_within_root(root_real: str, candidate: str) -> bool:
    try:
        cand_real = os.path.realpath(candidate)
        return os.path.commonpath([root_real, cand_real]) == root_real
    except (ValueError, OSError):
        return False


def find_duplicates(
    root: str,
    min_mb: int = 10,
    skipped_dirs: list[tuple[str, str]] | None = None,
) -> list[list[ScanItem]]:
    if not os.path.isdir(root) or is_reparse_point_path(root):
        if skipped_dirs is not None:
            skipped_dirs.append((root, "reparse point / symlink or invalid directory"))
        return []

    root_real = os.path.realpath(root)
    min_bytes = min_mb * 1024 * 1024
    by_size: dict[int, list[tuple[str, float]]] = {}
    stack = [root]

    while stack:
        current = stack.pop()
        if not _is_within_root(root_real, current):
            if skipped_dirs is not None:
                skipped_dirs.append((current, "outside selected root"))
            continue
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_file(follow_symlinks=False):
                            if not _is_within_root(root_real, entry.path):
                                continue
                            st = entry.stat(follow_symlinks=False)
                            if st.st_size >= min_bytes:
                                by_size.setdefault(st.st_size, []).append((entry.path, st.st_mtime))
                        elif entry.is_dir(follow_symlinks=False):
                            if is_reparse_point(entry) or not _is_within_root(root_real, entry.path):
                                if skipped_dirs is not None:
                                    skipped_dirs.append((entry.path, "reparse point / outside root"))
                                continue
                            stack.append(entry.path)
                    except OSError as exc:
                        if skipped_dirs is not None:
                            skipped_dirs.append((entry.path, str(exc)))
                        continue
        except OSError as exc:
            if skipped_dirs is not None:
                skipped_dirs.append((current, str(exc)))
            continue

    groups: list[list[ScanItem]] = []
    for sz, entries in by_size.items():
        if len(entries) < 2:
            continue
        by_partial: dict[str, list[tuple[str, float]]] = {}
        for p, mtime in entries:
            try:
                by_partial.setdefault(_file_hash(p, partial=True), []).append((p, mtime))
            except OSError:
                continue
        for p_entries in by_partial.values():
            if len(p_entries) < 2:
                continue
            by_full: dict[str, list[tuple[str, float]]] = {}
            for p, mtime in p_entries:
                try:
                    by_full.setdefault(_file_hash(p, partial=False), []).append((p, mtime))
                except OSError:
                    continue
            for full_entries in by_full.values():
                if len(full_entries) > 1:
                    groups.append(
                        [
                            ScanItem(
                                path=p,
                                size_bytes=sz,
                                kind="file",
                                details=f"{mtime:.0f}",
                                file_id=get_file_identity(p),
                            )
                            for p, mtime in sorted(full_entries, key=lambda x: x[1])
                        ]
                    )

    groups.sort(key=lambda g: g[0].size_bytes * (len(g) - 1), reverse=True)
    return groups
