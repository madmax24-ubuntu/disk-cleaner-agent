import ctypes
import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


@dataclass
class ScanItem:
    path: str
    size_bytes: int
    kind: str
    label: str = ""
    details: str = ""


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


def is_reparse_point(entry: os.DirEntry) -> bool:
    try:
        st = entry.stat(follow_symlinks=False)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return True


def dir_size_and_scan(
    root: str,
    min_file_bytes: int,
    large_files: list[ScanItem],
    dev_artifacts: list[ScanItem] | None = None,
    collect_dev: bool = False,
    dir_cache: dict[str, int] | None = None,
) -> int:
    key = root.lower()
    if dir_cache is not None and key in dir_cache:
        return dir_cache[key]

    total = 0
    dev_names = {"node_modules", ".venv", "venv", "__pycache__", "target"}
    post_stack: list[tuple[str, int]] = []
    stack: list[tuple[str, bool]] = [(root, False)]

    while stack:
        current, visited = stack.pop()
        curr_key = current.lower()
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
                            sz = entry.stat(follow_symlinks=False).st_size
                            local_files_sum += sz
                            if sz >= min_file_bytes:
                                large_files.append(
                                    ScanItem(path=entry.path, size_bytes=sz, kind="file")
                                )
                        elif entry.is_dir(follow_symlinks=False) and not is_reparse_point(entry):
                            if collect_dev and dev_artifacts is not None and entry.name in dev_names:
                                sub_sz = dir_size_and_scan(
                                    entry.path, min_file_bytes, large_files, None, False, dir_cache
                                )
                                local_files_sum += sub_sz
                                if sub_sz >= 200 * 1024 * 1024:
                                    dev_artifacts.append(
                                        ScanItem(path=entry.path, size_bytes=sub_sz, kind="dir", label=entry.name)
                                    )
                            else:
                                stack.append((entry.path, False))
                    except OSError:
                        continue
        except OSError:
            pass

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
    if rb.exists():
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

    try:
        with os.scandir(drive) as it:
            for entry in it:
                try:
                    if entry.is_file(follow_symlinks=False):
                        sz = entry.stat(follow_symlinks=False).st_size
                        if sz >= min_file_bytes:
                            large_files.append(ScanItem(path=entry.path, size_bytes=sz, kind="file"))
                    elif entry.is_dir(follow_symlinks=False) and not is_reparse_point(entry):
                        if skip_windows and entry.name.lower() == "windows":
                            continue
                        collect_dev = entry.name.lower() in {"users", "projects", "dev", "work"}
                        sz = dir_size_and_scan(
                            entry.path, min_file_bytes, large_files, dev_artifacts, collect_dev, dir_cache
                        )
                        if sz >= min_dir_bytes:
                            result.root_dirs.append(ScanItem(path=entry.path, size_bytes=sz, kind="dir"))
                except OSError:
                    continue
    except OSError:
        pass

    user_profile = os.environ.get("USERPROFILE", "")
    local_appdata = os.environ.get("LOCALAPPDATA", "")
    roaming_appdata = os.environ.get("APPDATA", "")
    sys_drive = os.environ.get("SystemDrive", "C:").lower()
    is_sys_drive = drive[0:2].lower() == sys_drive

    known_paths: list[tuple[str, str]] = []
    if is_sys_drive:
        known_paths = [
            (os.environ.get("TEMP", ""), "user_temp"),
            ("C:\\Windows\\Temp", "win_temp"),
            ("C:\\Windows\\SoftwareDistribution\\Download", "win_update"),
            ("C:\\$GetCurrent", "win_upgrade"),
            ("C:\\Windows.old", "win_old"),
            ("C:\\ProgramData\\Package Cache", "pkg_cache"),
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
        if p and os.path.exists(p):
            sz = dir_size_and_scan(p, 10**15, [], None, False, dir_cache)
            if sz >= 50 * 1024 * 1024:
                result.known_targets.append(
                    ScanItem(path=p, size_bytes=sz, kind="dir", label=tag)
                )

    rb_key = f"{drive.lower()}$recycle.bin"
    rb_size = dir_cache.get(rb_key)
    if rb_size is None:
        rb_size = get_recycle_bin_size(drive)
    if rb_size >= 50 * 1024 * 1024:
        result.known_targets.append(
            ScanItem(path=f"{drive}$Recycle.Bin", size_bytes=rb_size, kind="dir", label="recycle_bin")
        )

    if is_sys_drive and user_profile and os.path.exists(user_profile):
        try:
            with os.scandir(user_profile) as it:
                for entry in it:
                    if entry.is_dir(follow_symlinks=False) and not is_reparse_point(entry):
                        sz = dir_size_and_scan(entry.path, 10**15, [], None, False, dir_cache)
                        if sz >= min_dir_bytes:
                            result.user_dirs.append(ScanItem(path=entry.path, size_bytes=sz, kind="dir"))
        except OSError:
            pass

    seen_files: dict[str, ScanItem] = {}
    for f in large_files:
        seen_files[f.path.lower()] = f

    result.root_dirs.sort(key=lambda x: x.size_bytes, reverse=True)
    result.user_dirs.sort(key=lambda x: x.size_bytes, reverse=True)
    result.known_targets.sort(key=lambda x: x.size_bytes, reverse=True)
    result.large_files = sorted(seen_files.values(), key=lambda x: x.size_bytes, reverse=True)
    result.dev_artifacts = sorted(dev_artifacts, key=lambda x: x.size_bytes, reverse=True)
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


def find_duplicates(root: str, min_mb: int = 10) -> list[list[ScanItem]]:
    min_bytes = min_mb * 1024 * 1024
    by_size: dict[int, list[str]] = {}
    stack = [root]

    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_file(follow_symlinks=False):
                            sz = entry.stat(follow_symlinks=False).st_size
                            if sz >= min_bytes:
                                by_size.setdefault(sz, []).append(entry.path)
                        elif entry.is_dir(follow_symlinks=False) and not is_reparse_point(entry):
                            stack.append(entry.path)
                    except OSError:
                        continue
        except OSError:
            continue

    groups: list[list[ScanItem]] = []
    for sz, paths in by_size.items():
        if len(paths) < 2:
            continue
        by_partial: dict[str, list[str]] = {}
        for p in paths:
            try:
                by_partial.setdefault(_file_hash(p, partial=True), []).append(p)
            except OSError:
                continue
        for p_paths in by_partial.values():
            if len(p_paths) < 2:
                continue
            by_full: dict[str, list[str]] = {}
            for p in p_paths:
                try:
                    by_full.setdefault(_file_hash(p, partial=False), []).append(p)
                except OSError:
                    continue
            for full_paths in by_full.values():
                if len(full_paths) > 1:
                    groups.append([ScanItem(path=p, size_bytes=sz, kind="file") for p in sorted(full_paths)])

    groups.sort(key=lambda g: g[0].size_bytes * (len(g) - 1), reverse=True)
    return groups
