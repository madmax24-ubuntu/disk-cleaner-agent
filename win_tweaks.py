import ctypes
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
import winreg

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
STATE_VERSION = 1
_STATE_LOCK = threading.RLock()


class BackupStateError(RuntimeError):
    pass


def create_restore_point(description: str = "Disk Cleaner & Optimizer") -> str:
    code, out = _run_cmd(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            f"Checkpoint-Computer -Description '{description}' -RestorePointType 'MODIFY_SETTINGS'",
        ],
        timeout=120,
    )
    if code == 0:
        return "Точка восстановления создана."
    return f"Не удалось создать точку восстановления (возможно, защита системы отключена или недавно уже создавалась): {out[:200]}"


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run_cmd(args: list[str], timeout: int = 120) -> tuple[int, str]:
    res = subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )
    return res.returncode, (res.stdout + "\n" + res.stderr).strip()


def _is_reparse_point_path(path: str) -> bool:
    try:
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT) or os.path.islink(path)
    except OSError:
        return True


def _dir_size(path: str) -> int:
    if not path or not os.path.exists(path) or _is_reparse_point_path(path):
        return 0
    total = 0
    stack = [path]
    while stack:
        curr = stack.pop()
        if _is_reparse_point_path(curr):
            continue
        try:
            with os.scandir(curr) as it:
                for e in it:
                    try:
                        if e.is_file(follow_symlinks=False):
                            total += e.stat(follow_symlinks=False).st_size
                        elif e.is_dir(follow_symlinks=False) and not _is_reparse_point_path(e.path):
                            stack.append(e.path)
                    except OSError:
                        pass
        except OSError:
            pass
    return total


def _clear_dir_contents(path: str) -> tuple[int, int]:
    if not path or not os.path.isdir(path) or _is_reparse_point_path(path):
        return 0, 0
    deleted = 0
    skipped = 0
    for e in os.scandir(path):
        try:
            if _is_reparse_point_path(e.path):
                skipped += 1
                continue
            if e.is_dir(follow_symlinks=False):
                shutil.rmtree(e.path, ignore_errors=False)
                deleted += 1
            else:
                os.remove(e.path)
                deleted += 1
        except OSError:
            skipped += 1
    return deleted, skipped


def _get_service_state(service_name: str) -> str:
    code, out = _run_cmd(["sc", "query", service_name])
    if code != 0:
        return "error"
    low = out.lower()
    if "pending" in low or "ожидание" in low:
        return "pending"
    if "running" in low or "выполняется" in low:
        return "running"
    if "stopped" in low or "остановлена" in low:
        return "stopped"
    return "error"


def _reg_read(root: int, subkey: str, name: str, default=None):
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, name)
            return val
    except OSError:
        return default


def _reg_write_dword(root: int, subkey: str, name: str, value: int) -> None:
    with winreg.CreateKeyEx(root, subkey, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, int(value))


def _reg_write_sz(root: int, subkey: str, name: str, value: str) -> None:
    with winreg.CreateKeyEx(root, subkey, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, name, 0, winreg.REG_SZ, str(value))


def _reg_delete_val(root: int, subkey: str, name: str) -> None:
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, name)
    except OSError:
        pass


def _check_nagle_disabled() -> bool:
    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base, 0, winreg.KEY_READ) as k:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, idx)
                    idx += 1
                    full = f"{base}\\{sub}"
                    if _reg_read(winreg.HKEY_LOCAL_MACHINE, full, "TCPNoDelay", 0) == 1:
                        return True
                except OSError:
                    break
    except OSError:
        pass
    return False


def _set_nagle(enable: bool) -> None:
    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base, 0, winreg.KEY_READ) as k:
        idx = 0
        while True:
            try:
                sub = winreg.EnumKey(k, idx)
                idx += 1
                full = f"{base}\\{sub}"
                ip = _reg_read(winreg.HKEY_LOCAL_MACHINE, full, "DhcpIPAddress") or _reg_read(
                    winreg.HKEY_LOCAL_MACHINE, full, "IPAddress"
                )
                if ip:
                    if enable:
                        _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, full, "TcpAckFrequency", 1)
                        _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, full, "TCPNoDelay", 1)
                    else:
                        _reg_delete_val(winreg.HKEY_LOCAL_MACHINE, full, "TcpAckFrequency")
                        _reg_delete_val(winreg.HKEY_LOCAL_MACHINE, full, "TCPNoDelay")
            except OSError:
                break


@dataclass
class WinCleanTask:
    key: str
    title: str
    description: str
    needs_admin: bool
    status_text: str = ""


def _scan_broken_registry_paths() -> list[tuple[str, str]]:
    broken: list[tuple[str, str]] = []
    targets = [
        r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
    ]
    for subkey in targets:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as k:
                idx = 0
                while True:
                    try:
                        name, _, _ = winreg.EnumValue(k, idx)
                        idx += 1
                        clean_path = name.split(".FriendlyAppName")[0].split(".ApplicationCompany")[0]
                        if len(clean_path) > 3 and clean_path[1:3] == ":\\" and not os.path.exists(clean_path):
                            broken.append((subkey, name))
                    except OSError:
                        break
        except OSError:
            pass
    return broken


def _parse_driver_version(ver_str: str) -> tuple[int, ...]:
    tokens = ver_str.strip().split()
    ver_part = next((t for t in reversed(tokens) if "." in t), "")
    nums = []
    for part in ver_part.split("."):
        if part.isdigit():
            nums.append(int(part))
        else:
            break
    return tuple(nums)


def _count_old_oem_drivers() -> list[tuple[str, str]]:
    code, out = _run_cmd(["pnputil", "/enum-drivers"])
    if code != 0:
        return []
    blocks = out.split("\n\n")
    by_package: dict[tuple[str, str, str], list[tuple[tuple[int, ...], str, str]]] = {}
    for b in blocks:
        inf = ""
        orig = ""
        prov = ""
        cls = ""
        ver = ""
        for line in b.splitlines():
            low = line.lower()
            if ":" not in line:
                continue
            val = line.split(":", 1)[1].strip()
            if val.lower().endswith(".inf") and val.lower().startswith("oem"):
                inf = val
            elif "original name" in low or "исходное имя" in low:
                orig = val.lower()
            elif "provider" in low or "поставщик" in low:
                prov = val
            elif "class name" in low or "имя класса" in low:
                cls = val
            elif "driver version" in low or "версия драйвера" in low:
                ver = val
        if inf and orig and prov:
            by_package.setdefault((orig, prov, cls), []).append((_parse_driver_version(ver), ver, inf))

    candidates: list[tuple[str, str]] = []
    for (orig, prov, cls), items in by_package.items():
        if len(items) > 1 and all(ver_tuple for ver_tuple, _, _ in items):
            items_sorted = sorted(items, key=lambda x: x[0], reverse=True)
            for _, ver, inf in items_sorted[1:]:
                candidates.append((inf, f"{orig} / {prov} ({cls}, {ver})"))
    return candidates


def _win_paths() -> tuple[str, str, str, str]:
    sys_drive = os.environ.get("SystemDrive", "C:").rstrip("\\") + "\\"
    windir = os.environ.get("WINDIR", os.path.join(sys_drive, "Windows"))
    pdata = os.environ.get("ProgramData", os.path.join(sys_drive, "ProgramData"))
    local = os.environ.get("LOCALAPPDATA", "")
    return sys_drive, windir, pdata, local


def get_win_clean_tasks() -> list[WinCleanTask]:
    sys_drive, windir, pdata, local = _win_paths()

    wer_dirs = [
        os.path.join(pdata, "Microsoft", "Windows", "WER"),
        os.path.join(local, "CrashDumps"),
        os.path.join(windir, "Minidump"),
    ]
    wer_sz = sum(_dir_size(d) for d in wer_dirs) / (1024**2)

    wu_sz = _dir_size(os.path.join(windir, "SoftwareDistribution", "Download")) / (1024**2)
    do_sz = _dir_size(os.path.join(windir, "SoftwareDistribution", "DeliveryOptimization")) / (1024**2)
    logs_sz = (
        _dir_size(os.path.join(windir, "Logs", "CBS"))
        + _dir_size(os.path.join(windir, "Logs", "DISM"))
        + _dir_size(os.path.join(windir, "Panther"))
    ) / (1024**2)
    explorer_dir = os.path.join(local, "Microsoft", "Windows", "Explorer")
    thumb_sz = 0.0
    if os.path.isdir(explorer_dir):
        for e in os.scandir(explorer_dir):
            if e.is_file(follow_symlinks=False) and e.name.lower().startswith(("thumbcache_", "iconcache_")):
                try:
                    thumb_sz += e.stat(follow_symlinks=False).st_size / (1024**2)
                except OSError:
                    pass
    prefetch_sz = _dir_size(os.path.join(windir, "Prefetch")) / (1024**2)
    win_old_dir = os.path.join(sys_drive, "Windows.old")
    win_old_sz = _dir_size(win_old_dir) / (1024**2) if os.path.isdir(win_old_dir) else 0.0
    broken_reg = _scan_broken_registry_paths()
    old_drivers = _count_old_oem_drivers()

    _, rsv_out = _run_cmd(["dism", "/Online", "/Get-ReservedStorageState"])
    rsv_enabled = "enabled" in rsv_out.lower() or "включено" in rsv_out.lower()
    rsv_status = "Включено (~7 ГБ)" if rsv_enabled else "Отключено / нет прав"

    return [
        WinCleanTask(
            key="broken_reg",
            title="Мусор реестра (битые пути программ)",
            description="Записи MuiCache и AppCompatFlags в HKCU, ведущие на удалённые .exe. Перед очисткой делается бэкап .reg.",
            needs_admin=False,
            status_text=f"Битых записей: {len(broken_reg)}",
        ),
        WinCleanTask(
            key="wer_dumps",
            title="Отчёты об ошибках (WER) и дампы сбоев",
            description="Накопленные дампы памяти (Minidump, CrashDumps) и отчёты Windows Error Reporting.",
            needs_admin=False,
            status_text=f"{wer_sz:.1f} МБ",
        ),
        WinCleanTask(
            key="thumb_cache",
            title="Кэш эскизов и иконок Проводника",
            description="Файлы thumbcache_*.db и iconcache_*.db. Помогает при битых иконках и раздутом кэше.",
            needs_admin=False,
            status_text=f"{thumb_sz:.1f} МБ",
        ),
        WinCleanTask(
            key="win_logs",
            title="Старые журналы обновлений и установки Windows (CBS / DISM / Panther)",
            description="Логи обновлений и установки Windows, которые часто разрастаются на несколько гигабайт.",
            needs_admin=True,
            status_text=f"{logs_sz:.1f} МБ",
        ),
        WinCleanTask(
            key="win_update",
            title="Кэш загруженных обновлений Windows (SoftwareDistribution\\Download)",
            description="Временные файлы уже установленных обновлений Windows (с корректным управлением wuauserv).",
            needs_admin=True,
            status_text=f"{wu_sz:.1f} МБ",
        ),
        WinCleanTask(
            key="delivery_opt",
            title="Кэш Delivery Optimization Windows",
            description="Кэш P2P-раздачи обновлений Windows.",
            needs_admin=True,
            status_text=f"{do_sz:.1f} МБ",
        ),
        WinCleanTask(
            key="prefetch",
            title="Старый кэш Prefetch",
            description=f"Файлы предзагрузки программ ({os.path.join(windir, 'Prefetch')}). Windows пересоздаст актуальные.",
            needs_admin=True,
            status_text=f"{prefetch_sz:.1f} МБ",
        ),
        WinCleanTask(
            key="win_old",
            title="Удаление Windows.old (штатная очистка Windows)",
            description="Удаляет предыдущую установку Windows через штатный cleanmgr (Previous Installations).",
            needs_admin=True,
            status_text=f"{win_old_sz:.1f} МБ" if win_old_sz > 0 else "Отсутствует",
        ),
        WinCleanTask(
            key="old_drivers",
            title="Старые неиспользуемые драйверы (DriverStore)",
            description="Удаляет дублирующиеся старые версии oem*.inf через pnputil /delete-driver (активные не трогает).",
            needs_admin=True,
            status_text=f"Дублей: {len(old_drivers)}",
        ),
        WinCleanTask(
            key="winsxs",
            title="Очистка хранилища компонентов Windows (DISM)",
            description="Запускает dism /Online /Cleanup-Image /StartComponentCleanup для удаления устаревших системных файлов.",
            needs_admin=True,
            status_text="По запросу (1-3 мин)",
        ),
        WinCleanTask(
            key="reserved_storage",
            title="Отключить зарезервированное хранилище Windows (~7 ГБ)",
            description="Отключает резерв диска под будущие обновления Windows (DISM /Set-ReservedStorageState /State:Disabled).",
            needs_admin=True,
            status_text=rsv_status,
        ),
    ]


def run_win_clean_task(key: str) -> str:
    sys_drive, windir, pdata, local = _win_paths()
    if key == "broken_reg":
        broken = _scan_broken_registry_paths()
        if not broken:
            return "Битых записей не найдено."
        backup_dir = _backups_dir()
        backup_dir.mkdir(parents=True, exist_ok=True)
        backed_up: set[str] = set()
        failed_backups: list[str] = []
        for idx, subkey in enumerate(sorted({s for s, _ in broken})):
            reg_file = backup_dir / f"reg_backup_{idx}.reg"
            code, out = _run_cmd(["reg", "export", f"HKCU\\{subkey}", str(reg_file), "/y"])
            if code == 0 and reg_file.exists() and reg_file.stat().st_size > 0:
                backed_up.add(subkey)
            else:
                failed_backups.append(f"{subkey}: {out[:100]}")
        if not backed_up:
            return f"Очистка отменена: не удалось создать резервную копию реестра ({'; '.join(failed_backups)})."
        removed = 0
        skipped_no_backup = 0
        for subkey, name in broken:
            if subkey not in backed_up:
                skipped_no_backup += 1
                continue
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, name)
                    removed += 1
            except OSError:
                pass
        skip_note = f", пропущено без бэкапа: {skipped_no_backup}" if skipped_no_backup else ""
        return f"Удалено записей: {removed}{skip_note} (бэкап в папке backups)."

    if key == "wer_dumps":
        d_cnt, s_cnt = 0, 0
        for d in [
            os.path.join(pdata, "Microsoft", "Windows", "WER"),
            os.path.join(local, "CrashDumps"),
            os.path.join(windir, "Minidump"),
        ]:
            dd, ss = _clear_dir_contents(d)
            d_cnt += dd
            s_cnt += ss
        return f"Отчёты WER и дампы: удалено {d_cnt}, пропущено занятых {s_cnt}."

    if key == "thumb_cache":
        explorer_dir = os.path.join(local, "Microsoft", "Windows", "Explorer")
        d_cnt, s_cnt = 0, 0
        if os.path.isdir(explorer_dir):
            for e in os.scandir(explorer_dir):
                if e.is_file(follow_symlinks=False) and e.name.lower().startswith(("thumbcache_", "iconcache_")):
                    try:
                        os.remove(e.path)
                        d_cnt += 1
                    except OSError:
                        s_cnt += 1
        return f"Кэш эскизов: удалено {d_cnt}, пропущено занятых {s_cnt}."

    if key == "win_logs":
        d_cnt, s_cnt = 0, 0
        for d in [
            os.path.join(windir, "Logs", "CBS"),
            os.path.join(windir, "Logs", "DISM"),
            os.path.join(windir, "Panther"),
        ]:
            dd, ss = _clear_dir_contents(d)
            d_cnt += dd
            s_cnt += ss
        return f"Логи CBS/DISM/Panther: удалено {d_cnt}, пропущено занятых {s_cnt}."

    if key == "win_update":
        svc_state = _get_service_state("wuauserv")
        if svc_state == "error":
            return "Не удалось определить состояние службы wuauserv (очистка прервана)."
        if svc_state == "running":
            stop_code, stop_out = _run_cmd(["net", "stop", "wuauserv"])
            if stop_code != 0:
                return f"Не удалось остановить wuauserv: {stop_out[:180]}"
        restart_note = ""
        try:
            d_cnt, s_cnt = _clear_dir_contents(os.path.join(windir, "SoftwareDistribution", "Download"))
        finally:
            if svc_state == "running":
                start_code, start_out = _run_cmd(["net", "start", "wuauserv"])
                if start_code != 0:
                    restart_note = f" ВНИМАНИЕ: не удалось запустить wuauserv ({start_out[:120]})."
        return f"Кэш обновлений: удалено {d_cnt}, пропущено {s_cnt}.{restart_note}"

    if key == "delivery_opt":
        d_cnt, s_cnt = _clear_dir_contents(os.path.join(windir, "SoftwareDistribution", "DeliveryOptimization"))
        return f"Кэш Delivery Optimization: удалено {d_cnt}, пропущено {s_cnt}."

    if key == "prefetch":
        d_cnt, s_cnt = _clear_dir_contents(os.path.join(windir, "Prefetch"))
        return f"Кэш Prefetch: удалено {d_cnt}, пропущено {s_cnt}."

    if key == "win_old":
        win_old_dir = os.path.join(sys_drive, "Windows.old")
        if not os.path.isdir(win_old_dir):
            return "Каталог Windows.old отсутствует."
        vc_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches\Previous Installations"
        _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, vc_key, "StateFlags0099", 2)
        code, out = _run_cmd(["cleanmgr", "/sagerun:99"], timeout=300)
        return "Штатная очистка Windows.old завершена." if code == 0 else f"cleanmgr код {code}: {out[:200]}"

    if key == "old_drivers":
        drivers = _count_old_oem_drivers()
        if not drivers:
            return "Старых дублей драйверов не найдено."
        deleted = 0
        for inf, _ in drivers:
            code, _ = _run_cmd(["pnputil", "/delete-driver", inf])
            if code == 0:
                deleted += 1
        return f"Удалено старых пакетов драйверов: {deleted} из {len(drivers)}."

    if key == "winsxs":
        code, out = _run_cmd(["dism", "/Online", "/Cleanup-Image", "/StartComponentCleanup"], timeout=300)
        return "Очистка WinSxS завершена." if code == 0 else f"DISM код {code}: {out[:200]}"

    if key == "reserved_storage":
        code, out = _run_cmd(["dism", "/Online", "/Set-ReservedStorageState", "/State:Disabled"])
        return "Зарезервированное хранилище отключено." if code == 0 else f"DISM код {code}: {out[:200]}"

    return "Неизвестная задача."


@dataclass
class PerfTweak:
    key: str
    title: str
    impact: str
    description: str
    needs_admin: bool
    is_applied: bool = False
    status_text: str = ""


def get_perf_tweaks() -> list[PerfTweak]:
    hags = _reg_read(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode", 1) == 2
    game_mode = _reg_read(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\GameBar", "AllowAutoGameMode", 1) == 1
    dvr_off = (
        _reg_read(winreg.HKEY_CURRENT_USER, r"System\GameConfigStore", "GameDVR_Enabled", 1) == 0
        and _reg_read(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\GameDVR", "AllowGameDVR", 1) == 0
    )
    mpo_off = _reg_read(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode", 0) == 5
    mmcss_ok = (
        _reg_read(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games",
            "GPU Priority",
            2,
        )
        == 8
        and _reg_read(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
            "NetworkThrottlingIndex",
            10,
        )
        == 0xFFFFFFFF
    )
    mouse_raw = (
        _reg_read(winreg.HKEY_CURRENT_USER, r"Control Panel\Mouse", "MouseSpeed", "1") == "0"
        and _reg_read(winreg.HKEY_CURRENT_USER, r"Control Panel\Mouse", "MouseThreshold1", "6") == "0"
    )
    vbs_off = (
        _reg_read(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard",
            "EnableVirtualizationBasedSecurity",
            1,
        )
        == 0
        and _reg_read(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
            "Enabled",
            1,
        )
        == 0
    )

    _, pwr_out = _run_cmd(["powercfg", "/getactivescheme"])
    pwr_low = pwr_out.lower()
    high_pwr = (
        "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" in pwr_low
        or "e9a42b02-d5df-448d-aa00-03f14749eb61" in pwr_low
        or "максимальная производительность" in pwr_low
        or "высокая производительность" in pwr_low
        or "ultimate performance" in pwr_low
        or "high performance" in pwr_low
    )

    _, bcd_out = _run_cmd(["bcdedit", "/enum", "{current}"])
    bcd_ok = "disabledynamictick" in bcd_out.lower() and "yes" in bcd_out.lower()
    tsc_ok = "tscsyncpolicy" in bcd_out.lower() and "enhanced" in bcd_out.lower()

    _, usb_out = _run_cmd(["powercfg", "/qh", "SCHEME_CURRENT", "2a737441-1930-4402-8d77-b2bebba308a3", "48e6b7a6-50f5-4782-a5d4-53bb8f07e226"])
    usb_off = "0x00000000" in usb_out.lower()

    _, park_out = _run_cmd(["powercfg", "/qh", "SCHEME_CURRENT", "SUB_PROCESSOR", "CPMINCORES"])
    park_off = "0x00000064" in park_out.lower()

    diag_start = _reg_read(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\DiagTrack", "Start", 2) == 4
    nagle_off = _check_nagle_disabled()
    win32_prio = _reg_read(
        winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation", 2
    ) == 0x26
    bg_uwp_off = (
        _reg_read(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications",
            "GlobalUserDisabled",
            0,
        )
        == 1
    )
    pwr_throt_off = (
        _reg_read(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling",
            "PowerThrottlingOff",
            0,
        )
        == 1
    )

    return [
        PerfTweak(
            key="dvr_off",
            title="Отключить Game Bar / фоновую запись (GameDVR)",
            impact="Убирает фризы и инпут-лаг",
            description="Отключает фоновый захват экрана и оверлей Xbox GameDVR, мешающие frame-pacing.",
            needs_admin=True,
            is_applied=dvr_off,
            status_text="Применено (DVR выкл)" if dvr_off else "По умолчанию (вкл)",
        ),
        PerfTweak(
            key="mpo_off",
            title="Отключить MPO (Multi-Plane Overlay)",
            impact="Убирает микрофризы и мерцания",
            description="Официальный фикс NVIDIA/AMD для DWM-композитора: устраняет подёргивания в окне/Alt-Tab.",
            needs_admin=True,
            is_applied=mpo_off,
            status_text="Применено (MPO выкл)" if mpo_off else "По умолчанию (MPO вкл)",
        ),
        PerfTweak(
            key="hags",
            title="Включить Hardware-Accelerated GPU Scheduling (HAGS)",
            impact="Снижает задержку вывода",
            description="Переносит планирование очереди кадров с CPU напрямую на GPU (требуется перезагрузка).",
            needs_admin=True,
            is_applied=hags,
            status_text="Включено" if hags else "Отключено",
        ),
        PerfTweak(
            key="mmcss",
            title="Приоритет GPU/CPU для игр (MMCSS) + откл. Network Throttling",
            impact="Стабильный фреймтайм",
            description="Выставляет GPU Priority=8, Priority=6, High Scheduling для игр и убирает сетевой троттлинг.",
            needs_admin=True,
            is_applied=mmcss_ok,
            status_text="Применено" if mmcss_ok else "По умолчанию",
        ),
        PerfTweak(
            key="power_plan",
            title="План питания «Высокая / Максимальная производительность»",
            impact="Без парковки ядер и просадок",
            description="Активирует высокопроизводительный профиль питания и отключает засыпание процессора.",
            needs_admin=True,
            is_applied=high_pwr,
            status_text="Активен" if high_pwr else "Сбалансированный/другой",
        ),
        PerfTweak(
            key="mouse_raw",
            title="Отключить акселерацию мыши (1:1 Raw Input)",
            impact="Точный отклик мыши",
            description="Убирает «повышенную точность указателя» Windows (MouseSpeed=0, Threshold=0).",
            needs_admin=False,
            is_applied=mouse_raw,
            status_text="Отключена (1:1)" if mouse_raw else "Включена акселерация",
        ),
        PerfTweak(
            key="game_mode",
            title="Включить Игровой режим Windows (Game Mode)",
            impact="Меньше фоновых прерываний",
            description="Приоритет игровым процессам и подавление фоновых обновлений во время игры.",
            needs_admin=False,
            is_applied=game_mode,
            status_text="Включён" if game_mode else "Выключен",
        ),
        PerfTweak(
            key="bcd_timer",
            title="Отключить Dynamic Tick и HPET + Enhanced TSC Sync",
            impact="Ниже разброс задержки (DPC)",
            description="Отключает Dynamic Tick и useplatformclock, включает tscsyncpolicy Enhanced — снижает микрофризы и джиттер ввода.",
            needs_admin=True,
            is_applied=bcd_ok and tsc_ok,
            status_text="Применено" if (bcd_ok and tsc_ok) else "По умолчанию / нет прав",
        ),
        PerfTweak(
            key="usb_suspend",
            title="Отключить USB Selective Suspend",
            impact="Стабильный отклик мыши/клавиатуры",
            description="Запрещает Windows переводить USB-порты в энергосбережение — убирает микролаги периферии.",
            needs_admin=True,
            is_applied=usb_off,
            status_text="Отключено (макс. стабильность)" if usb_off else "По умолчанию (вкл)",
        ),
        PerfTweak(
            key="core_parking",
            title="Отключить парковку ядер CPU (Core Parking = 100%)",
            impact="Убирает резкие просадки FPS",
            description="Держит 100% ядер процессора активными без задержек на пробуждение при скачках нагрузки.",
            needs_admin=True,
            is_applied=park_off,
            status_text="Отключена (100% ядер)" if park_off else "По умолчанию",
        ),
        PerfTweak(
            key="nagle_off",
            title="Отключить алгоритм Нейгла (TCPNoDelay / TcpAckFrequency)",
            impact="Ниже сетевой инпут-лаг",
            description="Отправляет игровые TCP-пакеты мгновенно без буферизации и ожидания подтверждений.",
            needs_admin=True,
            is_applied=nagle_off,
            status_text="Отключён (мгновенный TCP)" if nagle_off else "По умолчанию",
        ),
        PerfTweak(
            key="diagtrack_off",
            title="Отключить службу телеметрии Windows (DiagTrack)",
            impact="Меньше фоновых фризов диска/CPU",
            description="Останавливает и отключает службу сбора телеметрии, создающую фоновую нагрузку.",
            needs_admin=True,
            is_applied=diag_start,
            status_text="Отключена" if diag_start else "Работает",
        ),
        PerfTweak(
            key="win32_prio",
            title="Приоритет активного окна (Win32PrioritySeparation = 0x26)",
            impact="Стабильнее фреймтайм и отклик",
            description="Оптимизирует планировщик CPU (Short, Variable, High) в пользу активного окна игры.",
            needs_admin=True,
            is_applied=win32_prio,
            status_text="Применено (0x26)" if win32_prio else "По умолчанию",
        ),
        PerfTweak(
            key="pwr_throt_off",
            title="Отключить Power Throttling для процессов",
            impact="Без троттлинга фоновых потоков",
            description="Отключает энергосберегающее замедление потоков (PowerThrottlingOff=1).",
            needs_admin=True,
            is_applied=pwr_throt_off,
            status_text="Отключён" if pwr_throt_off else "По умолчанию (вкл)",
        ),
        PerfTweak(
            key="bg_uwp_off",
            title="Отключить фоновые UWP-приложения Store",
            impact="Меньше фоновой активности",
            description="Запрещает приложениям Microsoft Store просыпаться и грузить систему в фоне.",
            needs_admin=False,
            is_applied=bg_uwp_off,
            status_text="Отключены" if bg_uwp_off else "Разрешены",
        ),
        PerfTweak(
            key="vbs_off",
            title="Отключить VBS / Memory Integrity (HVCI)",
            impact="+10–25% FPS в CPU-играх",
            description="Отключает виртуализацию безопасности ядра (сильно ускоряет игры, но снижает изоляцию).",
            needs_admin=True,
            is_applied=vbs_off,
            status_text="Отключена (макс. FPS)" if vbs_off else "Включена / по умолчанию",
        ),
    ]


_PERF_REG_TARGETS: dict[str, list[tuple[str, str, str]]] = {
    "dvr_off": [
        ("HKCU", r"System\GameConfigStore", "GameDVR_Enabled"),
        ("HKCU", r"System\GameConfigStore", "GameDVR_FSEBehaviorMode"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\GameDVR", "AllowGameDVR"),
    ],
    "mpo_off": [("HKLM", r"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode")],
    "hags": [("HKLM", r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode")],
    "mmcss": [
        ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "GPU Priority"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "Priority"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "Scheduling Category"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games", "SFIO Priority"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "NetworkThrottlingIndex"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "SystemResponsiveness"),
    ],
    "mouse_raw": [
        ("HKCU", r"Control Panel\Mouse", "MouseSpeed"),
        ("HKCU", r"Control Panel\Mouse", "MouseThreshold1"),
        ("HKCU", r"Control Panel\Mouse", "MouseThreshold2"),
    ],
    "game_mode": [("HKCU", r"Software\Microsoft\GameBar", "AllowAutoGameMode")],
    "win32_prio": [("HKLM", r"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation")],
    "pwr_throt_off": [("HKLM", r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling", "PowerThrottlingOff")],
    "bg_uwp_off": [
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled")
    ],
    "vbs_off": [
        ("HKLM", r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity"),
        (
            "HKLM",
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
            "Enabled",
        ),
    ],
}

_PERF_SVC_TARGETS: dict[str, list[str]] = {
    "diagtrack_off": ["DiagTrack"],
}


def _extract_power_guid(text: str) -> str:
    for token in text.split():
        if len(token) == 36 and token.count("-") == 4:
            return token
    return ""


def _parse_ac_dc_hex(text: str) -> tuple[str | None, str | None]:
    vals = [line.split(":", 1)[1].strip() for line in text.splitlines() if "0x" in line and ":" in line]
    ac = vals[0] if len(vals) >= 1 else None
    dc = vals[1] if len(vals) >= 2 else None
    return ac, dc


def _capture_nagle_interfaces() -> list[dict]:
    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    items: list[dict] = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base, 0, winreg.KEY_READ) as k:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, idx)
                    idx += 1
                    full = f"{base}\\{sub}"
                    ip = _reg_read(winreg.HKEY_LOCAL_MACHINE, full, "DhcpIPAddress") or _reg_read(
                        winreg.HKEY_LOCAL_MACHINE, full, "IPAddress"
                    )
                    if ip:
                        items.append(_capture_reg_entry("HKLM", full, "TcpAckFrequency"))
                        items.append(_capture_reg_entry("HKLM", full, "TCPNoDelay"))
                except OSError:
                    break
    except OSError:
        pass
    return items


def _list_power_scheme_guids() -> set[str]:
    code, out = _run_cmd(["powercfg", "/list"])
    if code != 0:
        raise RuntimeError(f"Ошибка powercfg /list ({code}): {out[:120]}")
    guids: set[str] = set()
    for line in out.splitlines():
        g = _extract_power_guid(line)
        if g:
            guids.add(g.lower())
    return guids


def _capture_perf_snapshot(key: str) -> dict:
    snap: dict = {
        "registry": [_capture_reg_entry(r, s, n) for r, s, n in _PERF_REG_TARGETS.get(key, [])],
        "services": [_capture_service_entry(svc) for svc in _PERF_SVC_TARGETS.get(key, [])],
    }
    if key == "power_plan":
        code, out = _run_cmd(["powercfg", "/getactivescheme"])
        guid = _extract_power_guid(out) if code == 0 else ""
        if code != 0 or not guid:
            raise RuntimeError(f"Не удалось определить активную схему питания: {out[:120]}")
        snap["power_guid"] = guid
    elif key == "usb_suspend":
        code, out = _run_cmd(["powercfg", "/qh", "SCHEME_CURRENT", "2a737441-1930-4402-8d77-b2bebba308a3", "48e6b7a6-50f5-4782-a5d4-53bb8f07e226"])
        if code != 0:
            raise RuntimeError(f"Ошибка powercfg /qh для USB Suspend: {out[:120]}")
        ac, dc = _parse_ac_dc_hex(out)
        if ac is None or dc is None:
            raise RuntimeError("Не удалось извлечь оба индекса AC/DC для USB Selective Suspend.")
        snap["ac_dc"] = [ac, dc]
    elif key == "core_parking":
        code, out = _run_cmd(["powercfg", "/qh", "SCHEME_CURRENT", "SUB_PROCESSOR", "CPMINCORES"])
        if code != 0:
            raise RuntimeError(f"Ошибка powercfg /qh для CPMINCORES: {out[:120]}")
        ac, dc = _parse_ac_dc_hex(out)
        if ac is None or dc is None:
            raise RuntimeError("Не удалось извлечь оба индекса AC/DC для парковки ядер.")
        snap["ac_dc"] = [ac, dc]
    elif key == "bcd_timer":
        code, out = _run_cmd(["bcdedit", "/enum", "{current}"])
        if code != 0:
            raise RuntimeError(f"Ошибка bcdedit /enum: {out[:120]}")
        low = out.lower()
        if "{current}" not in low and "identifier" not in low and "идентификатор" not in low:
            raise RuntimeError("Некорректный вывод bcdedit /enum {current}.")
        bcd: dict[str, str | None] = {"disabledynamictick": None, "tscsyncpolicy": None, "useplatformclock": None}
        for line in out.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and parts[0].lower() in bcd:
                bcd[parts[0].lower()] = parts[1]
        snap["bcd"] = bcd
    elif key == "nagle_off":
        snap["registry"].extend(_capture_nagle_interfaces())
    return snap


def _restore_perf_snapshot(key: str, snap: dict) -> list[str]:
    errors: list[str] = []
    for reg_entry in snap.get("registry", []):
        err = _restore_reg_entry(reg_entry)
        if err:
            errors.append(err)
    for svc_entry in snap.get("services", []):
        err = _restore_service_entry(svc_entry)
        if err:
            errors.append(err)
    if key == "power_plan":
        guid = snap.get("power_guid", "")
        if not guid:
            errors.append("Отсутствует исходный GUID схемы питания в снимке.")
        else:
            code, out = _run_cmd(["powercfg", "/setactive", guid])
            if code != 0:
                errors.append(f"powercfg setactive: {out[:100]}")
            else:
                created_guid = snap.get("created_guid", "")
                if created_guid and created_guid.lower() != guid.lower():
                    d_code, d_out = _run_cmd(["powercfg", "/delete", created_guid])
                    if d_code != 0:
                        errors.append(f"powercfg delete {created_guid}: {d_out[:100]}")
                elif snap.get("pending_cleanup"):
                    errors.append(
                        "Созданная ранее схема питания не была однозначно идентифицирована; проверьте powercfg /list вручную."
                    )
    elif key == "usb_suspend":
        ac, dc = snap.get("ac_dc", [None, None])
        if ac is None or dc is None:
            errors.append("В снимке USB Suspend отсутствуют значения AC/DC.")
        else:
            c1, o1 = _run_cmd(["powercfg", "/setacvalueindex", "SCHEME_CURRENT", "2a737441-1930-4402-8d77-b2bebba308a3", "48e6b7a6-50f5-4782-a5d4-53bb8f07e226", str(int(ac, 16))])
            c2, o2 = _run_cmd(["powercfg", "/setdcvalueindex", "SCHEME_CURRENT", "2a737441-1930-4402-8d77-b2bebba308a3", "48e6b7a6-50f5-4782-a5d4-53bb8f07e226", str(int(dc, 16))])
            c3, o3 = _run_cmd(["powercfg", "/setactive", "SCHEME_CURRENT"])
            for code, out, label in ((c1, o1, "AC"), (c2, o2, "DC"), (c3, o3, "setactive")):
                if code != 0:
                    errors.append(f"USB Suspend {label}: {out[:100]}")
    elif key == "core_parking":
        ac, dc = snap.get("ac_dc", [None, None])
        if ac is None or dc is None:
            errors.append("В снимке парковки ядер отсутствуют значения AC/DC.")
        else:
            c1, o1 = _run_cmd(["powercfg", "/setacvalueindex", "SCHEME_CURRENT", "SUB_PROCESSOR", "CPMINCORES", str(int(ac, 16))])
            c2, o2 = _run_cmd(["powercfg", "/setdcvalueindex", "SCHEME_CURRENT", "SUB_PROCESSOR", "CPMINCORES", str(int(dc, 16))])
            c3, o3 = _run_cmd(["powercfg", "/setactive", "SCHEME_CURRENT"])
            for code, out, label in ((c1, o1, "AC"), (c2, o2, "DC"), (c3, o3, "setactive")):
                if code != 0:
                    errors.append(f"Core Parking {label}: {out[:100]}")
    elif key == "bcd_timer":
        bcd = snap.get("bcd")
        if not isinstance(bcd, dict):
            errors.append("В снимке BCD отсутствуют исходные параметры.")
        else:
            for b_key, b_val in bcd.items():
                if b_val is None:
                    code, out = _run_cmd(["bcdedit", "/deletevalue", b_key])
                    low = out.lower()
                    if code != 0 and "not found" not in low and "не найден" not in low:
                        errors.append(f"bcdedit delete {b_key}: {out[:100]}")
                else:
                    code, out = _run_cmd(["bcdedit", "/set", b_key, b_val])
                    if code != 0:
                        errors.append(f"bcdedit {b_key}: {out[:100]}")
    return errors


def apply_perf_tweak(key: str, enable: bool) -> str:
    valid_keys = set(_PERF_REG_TARGETS) | set(_PERF_SVC_TARGETS) | {"power_plan", "usb_suspend", "core_parking", "bcd_timer", "nagle_off"}
    if key not in valid_keys:
        return "Неизвестная настройка."

    with _STATE_LOCK:
        try:
            state = _load_tweaks_state()
        except BackupStateError as exc:
            return str(exc)

        if not enable:
            snap = state.get(key)
            if not snap:
                return "Откат невозможен: резервная копия исходного состояния не найдена."
            errors = _restore_perf_snapshot(key, snap)
            if errors:
                return f"Откат выполнен с ошибками (резервная копия сохранена): {'; '.join(errors[:5])}"
            del state[key]
            try:
                _save_tweaks_state(state)
            except BackupStateError as exc:
                return f"Настройка восстановлена, но ошибка обновления файла бэкапа: {exc}"
            return "Исходное состояние полностью восстановлено."

        if key not in state:
            try:
                state[key] = _capture_perf_snapshot(key)
                _save_tweaks_state(state)
            except Exception as exc:
                return f"Ошибка создания резервной копии до применения: {exc}"

        snap = state[key]
        try:
            if key == "dvr_off":
                _reg_write_dword(winreg.HKEY_CURRENT_USER, r"System\GameConfigStore", "GameDVR_Enabled", 0)
                _reg_write_dword(winreg.HKEY_CURRENT_USER, r"System\GameConfigStore", "GameDVR_FSEBehaviorMode", 2)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\GameDVR", "AllowGameDVR", 0)
                return "Готово."
            if key == "mpo_off":
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode", 5)
                return "Готово (потребуется перезагрузка)."
            if key == "hags":
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode", 2)
                return "Готово (потребуется перезагрузка)."
            if key == "mmcss":
                games_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games"
                sys_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile"
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, games_key, "GPU Priority", 8)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, games_key, "Priority", 6)
                _reg_write_sz(winreg.HKEY_LOCAL_MACHINE, games_key, "Scheduling Category", "High")
                _reg_write_sz(winreg.HKEY_LOCAL_MACHINE, games_key, "SFIO Priority", "High")
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, sys_key, "NetworkThrottlingIndex", 0xFFFFFFFF)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, sys_key, "SystemResponsiveness", 0)
                return "Готово."
            if key == "power_plan":
                if snap.get("pending_cleanup"):
                    return (
                        "Незавершённое состояние схемы питания от предыдущего запуска: "
                        "сначала проверьте `powercfg /list` или выполните откат."
                    )
                created_guid = snap.get("created_guid", "")
                if created_guid:
                    existing = _list_power_scheme_guids()
                    if created_guid.lower() not in existing:
                        created_guid = ""
                if not created_guid:
                    before_guids = _list_power_scheme_guids()
                    d_code, d_out = _run_cmd(["powercfg", "-duplicatescheme", "e9a42b02-d5df-448d-aa00-03f14749eb61"])
                    if d_code != 0:
                        raise RuntimeError(f"powercfg -duplicatescheme ({d_code}): {d_out[:120]}")
                    snap["pending_cleanup"] = True
                    snap["ambiguous_before_guids"] = sorted(before_guids)
                    state["power_plan"] = snap
                    _save_tweaks_state(state)

                    after_guids = _list_power_scheme_guids()
                    created_guid = _extract_power_guid(d_out)
                    if created_guid and (created_guid.lower() in before_guids or created_guid.lower() not in after_guids):
                        created_guid = ""
                    if not created_guid:
                        diff = after_guids - before_guids
                        if len(diff) != 1:
                            snap["ambiguous_after_guids"] = sorted(after_guids)
                            state["power_plan"] = snap
                            _save_tweaks_state(state)
                            raise RuntimeError(
                                "Не удалось однозначно определить GUID созданной схемы питания через powercfg /list."
                            )
                        created_guid = next(iter(diff))
                    snap["created_guid"] = created_guid
                    snap.pop("pending_cleanup", None)
                    snap.pop("ambiguous_before_guids", None)
                    snap.pop("ambiguous_after_guids", None)
                    state["power_plan"] = snap
                    _save_tweaks_state(state)
                code, out = _run_cmd(["powercfg", "/setactive", created_guid])
                if code != 0:
                    raise RuntimeError(f"powercfg setactive {created_guid}: {out[:100]}")
                return "План питания обновлён."
            if key == "mouse_raw":
                _reg_write_sz(winreg.HKEY_CURRENT_USER, r"Control Panel\Mouse", "MouseSpeed", "0")
                _reg_write_sz(winreg.HKEY_CURRENT_USER, r"Control Panel\Mouse", "MouseThreshold1", "0")
                _reg_write_sz(winreg.HKEY_CURRENT_USER, r"Control Panel\Mouse", "MouseThreshold2", "0")
                return "Настройки мыши обновлены."
            if key == "game_mode":
                _reg_write_dword(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\GameBar", "AllowAutoGameMode", 1)
                return "Игровой режим обновлён."
            if key == "bcd_timer":
                for args in (
                    ["bcdedit", "/set", "disabledynamictick", "yes"],
                    ["bcdedit", "/set", "tscsyncpolicy", "Enhanced"],
                ):
                    code, out = _run_cmd(args)
                    if code != 0:
                        raise RuntimeError(f"bcdedit: {out[:100]}")
                del_code, del_out = _run_cmd(["bcdedit", "/deletevalue", "useplatformclock"])
                del_low = del_out.lower()
                if del_code != 0 and "not found" not in del_low and "не найден" not in del_low:
                    raise RuntimeError(f"bcdedit delete useplatformclock: {del_out[:100]}")
                return "Параметры BCD обновлены (потребуется перезагрузка)."
            if key == "usb_suspend":
                for args, lbl in (
                    (["powercfg", "/setacvalueindex", "SCHEME_CURRENT", "2a737441-1930-4402-8d77-b2bebba308a3", "48e6b7a6-50f5-4782-a5d4-53bb8f07e226", "0"], "AC"),
                    (["powercfg", "/setdcvalueindex", "SCHEME_CURRENT", "2a737441-1930-4402-8d77-b2bebba308a3", "48e6b7a6-50f5-4782-a5d4-53bb8f07e226", "0"], "DC"),
                    (["powercfg", "/setactive", "SCHEME_CURRENT"], "setactive"),
                ):
                    code, out = _run_cmd(args)
                    if code != 0:
                        raise RuntimeError(f"USB Suspend {lbl}: {out[:100]}")
                return "USB Selective Suspend обновлён."
            if key == "core_parking":
                for args, lbl in (
                    (["powercfg", "/setacvalueindex", "SCHEME_CURRENT", "SUB_PROCESSOR", "CPMINCORES", "100"], "AC"),
                    (["powercfg", "/setdcvalueindex", "SCHEME_CURRENT", "SUB_PROCESSOR", "CPMINCORES", "100"], "DC"),
                    (["powercfg", "/setactive", "SCHEME_CURRENT"], "setactive"),
                ):
                    code, out = _run_cmd(args)
                    if code != 0:
                        raise RuntimeError(f"Core Parking {lbl}: {out[:100]}")
                return "Параметры парковки ядер обновлены."
            if key == "nagle_off":
                _set_nagle(True)
                return "Параметры TCPNoDelay обновлены."
            if key == "diagtrack_off":
                _stop_and_disable_service("DiagTrack")
                return "Служба DiagTrack обновлена."
            if key == "win32_prio":
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation", 0x26)
                return "Win32PrioritySeparation обновлён."
            if key == "pwr_throt_off":
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling", "PowerThrottlingOff", 1)
                return "Power Throttling обновлён (потребуется перезагрузка)."
            if key == "bg_uwp_off":
                _reg_write_dword(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled", 1)
                return "Фоновые UWP-приложения обновлены."
            if key == "vbs_off":
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity", 0)
                _reg_write_dword(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
                    "Enabled",
                    0,
                )
                return "Параметры VBS/HVCI обновлены (потребуется перезагрузка)."
        except Exception as exc:
            rb_errors = _restore_perf_snapshot(key, snap)
            if rb_errors:
                return f"Ошибка применения ({exc}); частичный откат также с ошибками: {'; '.join(rb_errors[:3])}"
            return f"Ошибка применения ({exc}); выполнен автооткат к исходному состоянию."

    return "Неизвестная настройка."


def _is_tamper_protection_on() -> bool:
    tp = _reg_read(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows Defender\Features", "TamperProtection", 5)
    return tp in {1, 5}


def _is_firewall_disabled() -> bool:
    code, out = _run_cmd(["netsh", "advfirewall", "show", "allprofiles", "state"])
    if code != 0:
        return False
    low = out.lower()
    has_off = ("off" in low) or ("откл" in low)
    has_on = ("on" in low) or ("вкл" in low)
    return has_off and not has_on


def get_security_tweaks() -> list[PerfTweak]:
    pol = r"SOFTWARE\Policies\Microsoft\Windows Defender"
    rtp = pol + r"\Real-Time Protection"
    rt_local = r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection"
    policy_off = (
        _reg_read(winreg.HKEY_LOCAL_MACHINE, pol, "DisableAntiSpyware", 0) == 1
        and _reg_read(winreg.HKEY_LOCAL_MACHINE, rtp, "DisableRealtimeMonitoring", 0) == 1
    )
    rt_off = _reg_read(winreg.HKEY_LOCAL_MACHINE, rt_local, "DisableRealtimeMonitoring", 0) == 1
    svc_stopped = _get_service_state("WinDefend") != "running"
    def_off = policy_off or rt_off or svc_stopped
    tp_on = _is_tamper_protection_on()
    if policy_off:
        def_status = "Отключён (политики)"
    elif svc_stopped and rt_off:
        def_status = "Отключён (служба и Real-Time)"
    elif svc_stopped:
        def_status = "Отключён (служба остановлена)"
    elif rt_off:
        def_status = "Отключён (Real-Time выкл)"
    elif tp_on:
        def_status = "Включён (Tamper Protection активна)"
    else:
        def_status = "Включён"

    fw_off = _is_firewall_disabled()
    uac_sys = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    enable_lua = _reg_read(winreg.HKEY_LOCAL_MACHINE, uac_sys, "EnableLUA", 1)
    consent = _reg_read(winreg.HKEY_LOCAL_MACHINE, uac_sys, "ConsentPromptBehaviorAdmin", 5)
    prompt_sd = _reg_read(winreg.HKEY_LOCAL_MACHINE, uac_sys, "PromptOnSecureDesktop", 1)
    uac_off = (enable_lua == 0) or (consent == 0 and prompt_sd == 0)
    if enable_lua == 0:
        uac_status = "Отключён (EnableLUA=0)"
    elif consent == 0 and prompt_sd == 0:
        uac_status = "Отключён (без уведомлений)"
    else:
        uac_status = "Включён"

    tel_off = (
        _reg_read(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", 1)
        == 0
        and _reg_read(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\DiagTrack", "Start", 2) == 4
    )
    wu_off = (
        _reg_read(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate", 0)
        == 1
        and _reg_read(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\wuauserv", "Start", 3) == 4
    )
    bloat_off = (
        _reg_read(
            winreg.HKEY_CURRENT_USER, r"Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", 0
        )
        == 1
        and _reg_read(
            winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableWindowsConsumerFeatures", 0
        )
        == 1
    )

    return [
        PerfTweak(
            key="defender_off",
            title="Отключить Windows Defender (политики + Real-Time)",
            impact="Убирает фоновое сканирование",
            description=(
                "Записывает политики DisableAntiSpyware и Real-Time Protection, сохраняющиеся после обновлений. "
                "Если включена «Защита от подделки» (Tamper Protection), сначала отключите её в Безопасности Windows."
            ),
            needs_admin=True,
            is_applied=def_off,
            status_text=def_status,
        ),
        PerfTweak(
            key="firewall_off",
            title="Отключить Брандмауэр Windows (все профили)",
            impact="Нет фильтрации локального трафика",
            description="Выключает Windows Defender Firewall для Domain/Private/Public через netsh advfirewall.",
            needs_admin=True,
            is_applied=fw_off,
            status_text="Отключён" if fw_off else "Включён",
        ),
        PerfTweak(
            key="uac_off",
            title="Отключить UAC (Контроль учётных записей)",
            impact="Запуск без запросов подтверждения",
            description="Отключает запросы UAC (EnableLUA=0, ConsentPromptBehaviorAdmin=0). Требуется перезагрузка.",
            needs_admin=True,
            is_applied=uac_off,
            status_text=uac_status,
        ),
        PerfTweak(
            key="telemetry_full_off",
            title="Отключить всю телеметрию и сбор данных Windows",
            impact="Нет фоновой отправки данных",
            description="Ставит AllowTelemetry=0, отключает рекламный ID, уведомления отзывов, DiagTrack и dmwappushservice.",
            needs_admin=True,
            is_applied=tel_off,
            status_text="Отключена" if tel_off else "Включена",
        ),
        PerfTweak(
            key="updates_full_off",
            title="Полностью отключить обновления Windows",
            impact="Нет фоновых скачиваний и ребутов",
            description="Отключает автообновления через политики (NoAutoUpdate=1) и службы wuauserv / UsoSvc.",
            needs_admin=True,
            is_applied=wu_off,
            status_text="Отключены" if wu_off else "Включены",
        ),
        PerfTweak(
            key="bloat_components_off",
            title="Отключить Copilot, Cortana, виджеты и рекламу Windows",
            impact="Меньше фонового мусора и ОЗУ",
            description="Отключает Copilot, Cortana, Новости/Виджеты на панели задач, рекомендации и автоустановку приложений Store.",
            needs_admin=True,
            is_applied=bloat_off,
            status_text="Отключены" if bloat_off else "Включены",
        ),
    ]


_SEC_REG_TARGETS: dict[str, list[tuple[str, str, str]]] = {
    "defender_off": [
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiVirus"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableBehaviorMonitoring"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableOnAccessProtection"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableScanOnRealtimeEnable"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows Defender\Spynet", "SpynetReporting"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows Defender\Spynet", "SubmitSamplesConsent"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine", "MpEnablePus"),
    ],
    "uac_off": [
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "PromptOnSecureDesktop"),
    ],
    "telemetry_full_off": [
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "DoNotShowFeedbackNotifications"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "DisableOneSettingsDownloads"),
        ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled"),
        ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled"),
    ],
    "updates_full_off": [
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "AUOptions"),
    ],
    "bloat_components_off": [
        ("HKCU", r"Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot"),
        ("HKLM", r"Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "AllowCortana"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\Windows Feeds", "EnableFeeds"),
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarDa"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableWindowsConsumerFeatures"),
        ("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableSoftLanding"),
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-338388Enabled"),
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-338389Enabled"),
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-353694Enabled"),
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-353696Enabled"),
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SystemPaneSuggestionsEnabled"),
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SilentInstalledAppsEnabled"),
    ],
}

_SEC_SVC_TARGETS: dict[str, list[str]] = {
    "telemetry_full_off": ["DiagTrack", "dmwappushservice"],
    "updates_full_off": ["wuauserv", "UsoSvc"],
}


def _backups_dir() -> Path:
    local = os.environ.get("LOCALAPPDATA", "")
    if local:
        return Path(local) / "DiskCleanerOptimizer" / "backups"
    base = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
    return base / "backups"


def _state_backup_path() -> Path:
    return _backups_dir() / "tweaks_state.json"


def _wait_service_state(service_name: str, target_state: str, timeout_s: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while True:
        if _get_service_state(service_name) == target_state:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.25)


def _stop_and_disable_service(svc: str) -> None:
    cur = _get_service_state(svc)
    if cur == "pending":
        _wait_service_state(svc, "stopped", 5.0)
        cur = _get_service_state(svc)
    if cur in {"error", "pending"}:
        raise RuntimeError(f"Недостоверное состояние службы {svc}: {cur}")
    if cur == "running":
        c_stop, o_stop = _run_cmd(["sc", "stop", svc])
        if c_stop != 0 and "1062" not in o_stop:
            raise RuntimeError(f"sc stop {svc}: {o_stop[:120]}")
        if not _wait_service_state(svc, "stopped", 10.0):
            raise RuntimeError(f"Служба {svc} не остановилась за отведённое время.")
    c_cfg, o_cfg = _run_cmd(["sc", "config", svc, "start=", "disabled"])
    if c_cfg != 0:
        raise RuntimeError(f"sc config {svc}: {o_cfg[:120]}")
    actual_start = _reg_read(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{svc}", "Start", None)
    if actual_start is None or int(actual_start) != 4:
        raise RuntimeError(f"Не удалось подтвердить тип запуска службы {svc} = disabled (Start={actual_start}).")
    if _get_service_state(svc) != "stopped":
        raise RuntimeError(f"Служба {svc} не находится в состоянии stopped после настройки.")


def _load_tweaks_state() -> dict:
    p = _state_backup_path()
    if not p.exists():
        return {}
    try:
        raw_text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise BackupStateError(f"Ошибка чтения файла резервных копий ({p}): {exc}") from exc

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        corrupt_copy = p.with_name(f"tweaks_state.corrupt.{int(time.time())}.json")
        try:
            shutil.copy2(p, corrupt_copy)
        except OSError:
            pass
        raise BackupStateError(
            f"Файл резервных копий повреждён (сохранён для диагностики в {corrupt_copy.name}). "
            "Новые изменения заблокированы до устранения проблемы."
        ) from exc

    if not isinstance(parsed, dict):
        raise BackupStateError("Некорректная структура файла резервных копий (ожидался JSON-объект).")

    if "version" in parsed and "tweaks" in parsed:
        if parsed["version"] != STATE_VERSION or not isinstance(parsed["tweaks"], dict):
            raise BackupStateError("Неподдерживаемая версия или структура файла резервных копий.")
        tweaks = parsed["tweaks"]
    else:
        tweaks = parsed

    for k, v in tweaks.items():
        if not isinstance(k, str) or not isinstance(v, dict) or "registry" not in v:
            raise BackupStateError(f"Повреждённая запись снимка '{k}' в файле резервных копий.")
    return dict(tweaks)


def _save_tweaks_state(state: dict) -> None:
    p = _state_backup_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"version": STATE_VERSION, "tweaks": state}, ensure_ascii=False, indent=2)
        tmp = p.with_name(f"{p.stem}.{os.getpid()}.{threading.get_ident()}.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        check = json.loads(tmp.read_text(encoding="utf-8"))
        if check.get("version") != STATE_VERSION:
            raise BackupStateError("Проверка записанного временного файла резервной копии не пройдена.")
        os.replace(tmp, p)
    except BackupStateError:
        raise
    except OSError as exc:
        raise BackupStateError(f"Не удалось атомарно сохранить файл резервных копий: {exc}") from exc


def _root_from_name(name: str) -> int:
    return winreg.HKEY_LOCAL_MACHINE if name == "HKLM" else winreg.HKEY_CURRENT_USER


def _capture_reg_entry(root_name: str, subkey: str, name: str) -> dict:
    root = _root_from_name(root_name)
    try:
        key_handle = winreg.OpenKey(root, subkey, 0, winreg.KEY_READ)
    except FileNotFoundError:
        return {
            "root": root_name,
            "subkey": subkey,
            "name": name,
            "exists": False,
            "key_existed": False,
            "reg_type": None,
            "value": None,
        }
    except OSError as exc:
        if getattr(exc, "winerror", None) == 2:
            return {
                "root": root_name,
                "subkey": subkey,
                "name": name,
                "exists": False,
                "key_existed": False,
                "reg_type": None,
                "value": None,
            }
        raise RuntimeError(f"Нет доступа к разделу реестра {root_name}\\{subkey}: {exc}") from exc

    with key_handle as k:
        try:
            val, reg_type = winreg.QueryValueEx(k, name)
            if isinstance(val, bytes):
                val = list(val)
            return {
                "root": root_name,
                "subkey": subkey,
                "name": name,
                "exists": True,
                "key_existed": True,
                "reg_type": reg_type,
                "value": val,
            }
        except FileNotFoundError:
            return {
                "root": root_name,
                "subkey": subkey,
                "name": name,
                "exists": False,
                "key_existed": True,
                "reg_type": None,
                "value": None,
            }
        except OSError as exc:
            if getattr(exc, "winerror", None) == 2:
                return {
                    "root": root_name,
                    "subkey": subkey,
                    "name": name,
                    "exists": False,
                    "key_existed": True,
                    "reg_type": None,
                    "value": None,
                }
            raise RuntimeError(f"Ошибка чтения параметра {root_name}\\{subkey}\\{name}: {exc}") from exc


def _restore_reg_entry(entry: dict) -> str | None:
    root = _root_from_name(entry["root"])
    subkey = entry["subkey"]
    name = entry["name"]
    try:
        if not entry.get("exists"):
            try:
                with winreg.OpenKey(root, subkey, 0, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, name)
            except FileNotFoundError:
                pass
            except OSError as exc:
                if getattr(exc, "winerror", None) != 2:
                    return f"Реестр {entry['root']}\\{subkey}\\{name}: {exc}"
            if entry.get("key_existed") is False:
                try:
                    with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as k:
                        sub_cnt, val_cnt, _ = winreg.QueryInfoKey(k)
                    if sub_cnt == 0 and val_cnt == 0:
                        winreg.DeleteKey(root, subkey)
                except OSError:
                    pass
            return None
        val = entry["value"]
        reg_type = entry["reg_type"]
        if reg_type == winreg.REG_BINARY and isinstance(val, list):
            val = bytes(val)
        with winreg.CreateKeyEx(root, subkey, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, reg_type, val)
        return None
    except OSError as exc:
        return f"Реестр {entry['root']}\\{subkey}\\{name}: {exc}"


def _capture_service_entry(svc_name: str) -> dict:
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{svc_name}", 0, winreg.KEY_READ
        ) as k:
            start_val, _ = winreg.QueryValueEx(k, "Start")
    except OSError as exc:
        raise RuntimeError(f"Не удалось прочитать тип запуска службы {svc_name}: {exc}") from exc

    state = _get_service_state(svc_name)
    if state in {"error", "pending"}:
        raise RuntimeError(f"Не удалось достоверно определить состояние службы {svc_name} (статус: {state}).")
    return {"name": svc_name, "start_type": int(start_val), "running": state == "running"}


def _restore_service_entry(entry: dict) -> str | None:
    svc = entry["name"]
    start_val = entry.get("start_type")
    start_map = {0: "boot", 1: "system", 2: "auto", 3: "demand", 4: "disabled"}
    errors: list[str] = []
    if start_val is None:
        errors.append(f"В снимке службы {svc} отсутствует исходный start_type.")
    else:
        try:
            _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{svc}", "Start", int(start_val))
        except OSError as exc:
            errors.append(f"{svc} Start: {exc}")
        mode = start_map.get(int(start_val))
        if mode:
            code, out = _run_cmd(["sc", "config", svc, "start=", mode])
            if code != 0:
                errors.append(f"sc config {svc}: {out[:100]}")
        actual_start = _reg_read(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{svc}", "Start", None)
        if actual_start is None or int(actual_start) != int(start_val):
            errors.append(f"{svc} Start={actual_start} вместо {start_val}")
    want_running = bool(entry.get("running"))
    cur_state = _get_service_state(svc)
    if cur_state == "pending":
        _wait_service_state(svc, "running" if want_running else "stopped", 5.0)
        cur_state = _get_service_state(svc)
    if cur_state in {"error", "pending"}:
        errors.append(f"Недостоверное состояние службы {svc}: {cur_state}")
    elif want_running:
        if cur_state != "running":
            code, out = _run_cmd(["sc", "start", svc])
            if code != 0:
                errors.append(f"sc start {svc}: {out[:100]}")
            elif not _wait_service_state(svc, "running", 10.0):
                errors.append(f"Служба {svc} не перешла в состояние running после запуска.")
    else:
        if cur_state == "running":
            code, out = _run_cmd(["sc", "stop", svc])
            if code != 0 and "1062" not in out:
                errors.append(f"sc stop {svc}: {out[:100]}")
            elif not _wait_service_state(svc, "stopped", 10.0):
                errors.append(f"Служба {svc} осталась запущенной после остановки.")
    return "; ".join(errors) if errors else None


def _capture_firewall_profiles() -> dict[str, bool]:
    profiles: dict[str, bool] = {}
    for prof in ("domain", "private", "public"):
        code, out = _run_cmd(["netsh", "advfirewall", "show", f"{prof}profile", "state"])
        if code != 0:
            raise RuntimeError(f"Не удалось прочитать состояние Firewall ({prof}): {out[:120]}")
        low = out.lower()
        if "off" in low or "откл" in low:
            profiles[prof] = False
        elif "on" in low or "вкл" in low:
            profiles[prof] = True
        else:
            raise RuntimeError(f"Неизвестный статус Firewall ({prof}): {out[:120]}")
    return profiles


def _restore_firewall_profiles(profiles: dict[str, bool]) -> list[str]:
    errors: list[str] = []
    for prof, is_on in profiles.items():
        state = "on" if is_on else "off"
        code, out = _run_cmd(["netsh", "advfirewall", "set", f"{prof}profile", "state", state])
        if code != 0:
            errors.append(f"Firewall {prof}: {out[:100]}")
    return errors


def _capture_security_snapshot(key: str) -> dict:
    snap: dict = {
        "registry": [_capture_reg_entry(r, s, n) for r, s, n in _SEC_REG_TARGETS.get(key, [])],
        "services": [_capture_service_entry(svc) for svc in _SEC_SVC_TARGETS.get(key, [])],
    }
    if key == "firewall_off":
        snap["firewall"] = _capture_firewall_profiles()
    if key == "defender_off":
        code, out = _run_cmd(
            ["powershell", "-NoProfile", "-Command", "(Get-MpPreference).DisableRealtimeMonitoring"]
        )
        low = out.strip().lower()
        if code != 0 or low not in {"true", "false"}:
            raise RuntimeError(f"Не удалось достоверно определить состояние Defender Real-Time Protection: {out[:120]}")
        snap["mp_realtime_disabled"] = low == "true"
    return snap


def _restore_security_snapshot(key: str, snap: dict) -> list[str]:
    errors: list[str] = []
    for reg_entry in snap.get("registry", []):
        err = _restore_reg_entry(reg_entry)
        if err:
            errors.append(err)
    for svc_entry in snap.get("services", []):
        err = _restore_service_entry(svc_entry)
        if err:
            errors.append(err)
    if key == "firewall_off" and "firewall" in snap:
        errors.extend(_restore_firewall_profiles(snap["firewall"]))
    if key == "defender_off":
        mp_val = snap.get("mp_realtime_disabled")
        if mp_val is None:
            errors.append("В снимке Defender отсутствует исходное состояние mp_realtime_disabled.")
        else:
            val = "$true" if mp_val else "$false"
            code, out = _run_cmd(
                ["powershell", "-NoProfile", "-Command", f"Set-MpPreference -DisableRealtimeMonitoring {val}"]
            )
            if code != 0:
                errors.append(f"Set-MpPreference: {out[:100]}")
    return errors


def apply_security_tweak(key: str, enable: bool) -> str:
    if key not in {"defender_off", "firewall_off", "uac_off", "telemetry_full_off", "updates_full_off", "bloat_components_off"}:
        return "Неизвестная настройка."

    with _STATE_LOCK:
        try:
            state = _load_tweaks_state()
        except BackupStateError as exc:
            return str(exc)

        if not enable:
            snap = state.get(key)
            if not snap:
                return "Откат невозможен: резервная копия исходного состояния не найдена."
            errors = _restore_security_snapshot(key, snap)
            if errors:
                return f"Откат выполнен с ошибками (резервная копия сохранена): {'; '.join(errors[:5])}"
            del state[key]
            try:
                _save_tweaks_state(state)
            except BackupStateError as exc:
                return f"Настройка восстановлена, но ошибка обновления файла бэкапа: {exc}"
            reboot_note = " (потребуется перезагрузка)" if key in {"defender_off", "uac_off"} else ""
            return f"Исходное состояние полностью восстановлено{reboot_note}."

        if key not in state:
            try:
                state[key] = _capture_security_snapshot(key)
                _save_tweaks_state(state)
            except Exception as exc:
                return f"Ошибка создания резервной копии до применения: {exc}"

        snap = state[key]
        try:
            if key == "defender_off":
                pol = r"SOFTWARE\Policies\Microsoft\Windows Defender"
                rtp = pol + r"\Real-Time Protection"
                spynet = pol + r"\Spynet"
                mpeng = pol + r"\MpEngine"
                tp_note = ""
                if _is_tamper_protection_on():
                    tp_note = (
                        " ВНИМАНИЕ: включена Tamper Protection — отключите её вручную в "
                        "«Безопасность Windows -> Защита от вирусов -> Управление настройками», иначе Windows вернёт защиту."
                    )
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, pol, "DisableAntiSpyware", 1)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, pol, "DisableAntiVirus", 1)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, rtp, "DisableRealtimeMonitoring", 1)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, rtp, "DisableBehaviorMonitoring", 1)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, rtp, "DisableOnAccessProtection", 1)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, rtp, "DisableScanOnRealtimeEnable", 1)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, spynet, "SpynetReporting", 0)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, spynet, "SubmitSamplesConsent", 2)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, mpeng, "MpEnablePus", 0)
                mp_code, mp_out = _run_cmd(
                    ["powershell", "-NoProfile", "-Command", "Set-MpPreference -DisableRealtimeMonitoring $true"]
                )
                if mp_code != 0 and not tp_note:
                    raise RuntimeError(f"Set-MpPreference: {mp_out[:120]}")
                return f"Политики отключения Defender применены (потребуется перезагрузка).{tp_note}"

            if key == "firewall_off":
                code, out = _run_cmd(["netsh", "advfirewall", "set", "allprofiles", "state", "off"])
                if code != 0:
                    raise RuntimeError(f"netsh код {code}: {out[:160]}")
                return "Брандмауэр Windows отключён (исходные состояния профилей сохранены)."

            if key == "uac_off":
                uac_sys = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, uac_sys, "EnableLUA", 0)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, uac_sys, "ConsentPromptBehaviorAdmin", 0)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, uac_sys, "PromptOnSecureDesktop", 0)
                return "UAC отключён (потребуется перезагрузка; исходные настройки сохранены)."

            if key == "telemetry_full_off":
                dc = r"SOFTWARE\Policies\Microsoft\Windows\DataCollection"
                adv = r"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo"
                priv = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy"
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, dc, "AllowTelemetry", 0)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, dc, "DoNotShowFeedbackNotifications", 1)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, dc, "DisableOneSettingsDownloads", 1)
                _reg_write_dword(winreg.HKEY_CURRENT_USER, adv, "Enabled", 0)
                _reg_write_dword(winreg.HKEY_CURRENT_USER, priv, "TailoredExperiencesWithDiagnosticDataEnabled", 0)
                for svc in ("DiagTrack", "dmwappushservice"):
                    _stop_and_disable_service(svc)
                return "Вся телеметрия отключена (исходные состояния служб и реестра сохранены)."

            if key == "updates_full_off":
                wu_pol = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, wu_pol, "NoAutoUpdate", 1)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, wu_pol, "AUOptions", 1)
                for svc in ("wuauserv", "UsoSvc"):
                    _stop_and_disable_service(svc)
                return "Обновления Windows полностью отключены (исходные параметры сохранены)."

            if key == "bloat_components_off":
                cop = r"Software\Policies\Microsoft\Windows\WindowsCopilot"
                cloud = r"SOFTWARE\Policies\Microsoft\Windows\CloudContent"
                search_pol = r"SOFTWARE\Policies\Microsoft\Windows\Windows Search"
                feeds = r"SOFTWARE\Policies\Microsoft\Windows\Windows Feeds"
                cdm = r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
                _reg_write_dword(winreg.HKEY_CURRENT_USER, cop, "TurnOffWindowsCopilot", 1)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, cop, "TurnOffWindowsCopilot", 1)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, search_pol, "AllowCortana", 0)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, feeds, "EnableFeeds", 0)
                _reg_write_dword(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarDa", 0)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, cloud, "DisableWindowsConsumerFeatures", 1)
                _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, cloud, "DisableSoftLanding", 1)
                for val_name in (
                    "SubscribedContent-338388Enabled",
                    "SubscribedContent-338389Enabled",
                    "SubscribedContent-353694Enabled",
                    "SubscribedContent-353696Enabled",
                    "SystemPaneSuggestionsEnabled",
                    "SilentInstalledAppsEnabled",
                ):
                    _reg_write_dword(winreg.HKEY_CURRENT_USER, cdm, val_name, 0)
                return "Copilot, Cortana, виджеты и реклама отключены (исходные параметры сохранены)."
        except Exception as exc:
            rb_errors = _restore_security_snapshot(key, snap)
            if rb_errors:
                return f"Ошибка применения ({exc}); частичный откат также с ошибками: {'; '.join(rb_errors[:3])}"
            return f"Ошибка применения ({exc}); выполнен автооткат к исходному состоянию."

    return "Неизвестная настройка."
