import ctypes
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
) -> int:
    total = 0
    stack = [root]
    dev_names = {"node_modules", ".venv", "venv", "__pycache__", "target"}

    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_file(follow_symlinks=False):
                            sz = entry.stat(follow_symlinks=False).st_size
                            total += sz
                            if sz >= min_file_bytes:
                                large_files.append(
                                    ScanItem(path=entry.path, size_bytes=sz, kind="file")
                                )
                        elif entry.is_dir(follow_symlinks=False) and not is_reparse_point(entry):
                            if collect_dev and dev_artifacts is not None and entry.name in dev_names:
                                sub_sz = dir_size_and_scan(entry.path, min_file_bytes, large_files, None, False)
                                total += sub_sz
                                if sub_sz >= 200 * 1024 * 1024:
                                    dev_artifacts.append(
                                        ScanItem(path=entry.path, size_bytes=sub_sz, kind="dir", label=entry.name)
                                    )
                            else:
                                stack.append(entry.path)
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def get_disk_usage(drive: str) -> tuple[int, int, int]:
    total = ctypes.c_ulonglong(0)
    free = ctypes.c_ulonglong(0)
    ctypes.windll.kernel32.GetDiskFreeSpaceExW(
        ctypes.c_wchar_p(drive), None, ctypes.pointer(total), ctypes.pointer(free)
    )
    used = total.value - free.value
    return total.value, used, free.value


def get_recycle_bin_size() -> int:
    total = 0
    rb = Path("C:\\$Recycle.Bin")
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

    user_profile = os.environ.get("USERPROFILE", "")
    local_appdata = os.environ.get("LOCALAPPDATA", "")
    roaming_appdata = os.environ.get("APPDATA", "")

    known_paths = [
        (os.environ.get("TEMP", ""), "user_temp"),
        ("C:\\Windows\\Temp", "win_temp"),
        ("C:\\Windows\\SoftwareDistribution\\Download", "win_update"),
        ("C:\\$GetCurrent", "win_upgrade"),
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
            sz = dir_size_and_scan(p, 10**15, [])
            if sz >= 50 * 1024 * 1024:
                result.known_targets.append(
                    ScanItem(path=p, size_bytes=sz, kind="dir", label=tag)
                )

    rb_size = get_recycle_bin_size()
    if rb_size >= 50 * 1024 * 1024:
        result.known_targets.append(
            ScanItem(path="C:\\$Recycle.Bin", size_bytes=rb_size, kind="dir", label="recycle_bin")
        )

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
                        sz = dir_size_and_scan(entry.path, min_file_bytes, large_files, dev_artifacts, collect_dev)
                        if sz >= min_dir_bytes:
                            result.root_dirs.append(ScanItem(path=entry.path, size_bytes=sz, kind="dir"))
                except OSError:
                    continue
    except OSError:
        pass

    if user_profile and os.path.exists(user_profile):
        try:
            with os.scandir(user_profile) as it:
                for entry in it:
                    if entry.is_dir(follow_symlinks=False) and not is_reparse_point(entry):
                        sz = dir_size_and_scan(entry.path, 10**15, [])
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
