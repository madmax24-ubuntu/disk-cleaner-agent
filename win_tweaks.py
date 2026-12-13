import ctypes
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
import winreg

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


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


def _dir_size(path: str) -> int:
    if not path or not os.path.exists(path):
        return 0
    total = 0
    stack = [path]
    while stack:
        curr = stack.pop()
        try:
            with os.scandir(curr) as it:
                for e in it:
                    try:
                        if e.is_file(follow_symlinks=False):
                            total += e.stat(follow_symlinks=False).st_size
                        elif e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                    except OSError:
                        pass
        except OSError:
            pass
    return total


def _clear_dir_contents(path: str) -> None:
    if not path or not os.path.isdir(path):
        return
    for e in os.scandir(path):
        try:
            if e.is_dir(follow_symlinks=False):
                shutil.rmtree(e.path, ignore_errors=True)
            else:
                os.remove(e.path)
        except OSError:
            pass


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


def _count_old_oem_drivers() -> list[tuple[str, str]]:
    code, out = _run_cmd(["pnputil", "/enum-drivers"])
    if code != 0:
        return []
    blocks = out.split("\n\n")
    by_provider_class: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for b in blocks:
        inf = ""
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
            elif "provider" in low or "поставщик" in low:
                prov = val
            elif "class name" in low or "имя класса" in low:
                cls = val
            elif "driver version" in low or "версия драйвера" in low:
                ver = val
        if inf and prov:
            by_provider_class.setdefault((prov, cls), []).append((ver, inf))

    candidates: list[tuple[str, str]] = []
    for (prov, cls), items in by_provider_class.items():
        if len(items) > 1:
            items_sorted = sorted(items, key=lambda x: x[0], reverse=True)
            for ver, inf in items_sorted[1:]:
                candidates.append((inf, f"{prov} ({cls}, {ver})"))
    return candidates


def get_win_clean_tasks() -> list[WinCleanTask]:
    local = os.environ.get("LOCALAPPDATA", "")

    wer_dirs = [
        r"C:\ProgramData\Microsoft\Windows\WER",
        os.path.join(local, "CrashDumps"),
        r"C:\Windows\Minidump",
    ]
    wer_sz = sum(_dir_size(d) for d in wer_dirs) / (1024**2)

    do_sz = _dir_size(r"C:\Windows\SoftwareDistribution\DeliveryOptimization") / (1024**2)
    broken_reg = _scan_broken_registry_paths()
    old_drivers = _count_old_oem_drivers()

    return [
        WinCleanTask(
            key="broken_reg",
            title="Мусор реестра (битые пути программ)",
            description="Записи MuiCache и AppCompatFlags в HKCU, ведущие на удалённые .exe. Перед очисткой делается бэкап .reg.",
            needs_admin=False,
            status_text=f"Найдено битых записей: {len(broken_reg)}",
        ),
        WinCleanTask(
            key="wer_dumps",
            title="Отчёты об ошибках (WER) и дампы сбоев",
            description="Накопленные дампы памяти и отчёты Windows Error Reporting.",
            needs_admin=False,
            status_text=f"Размер: {wer_sz:.1f} МБ",
        ),
        WinCleanTask(
            key="delivery_opt",
            title="Кэш Delivery Optimization Windows",
            description="Кэш P2P-раздачи обновлений Windows.",
            needs_admin=True,
            status_text=f"Размер: {do_sz:.1f} МБ",
        ),
        WinCleanTask(
            key="old_drivers",
            title="Старые неиспользуемые драйверы (DriverStore)",
            description="Удаляет дублирующиеся старые версии oem*.inf через `pnputil /delete-driver` (без /force — активные не трогает).",
            needs_admin=True,
            status_text=f"Старых дублей: {len(old_drivers)}",
        ),
        WinCleanTask(
            key="winsxs",
            title="Очистка хранилища компонентов Windows (DISM)",
            description="Запускает `dism /Online /Cleanup-Image /StartComponentCleanup` для удаления устаревших версий системных файлов.",
            needs_admin=True,
            status_text="Выполняется по запросу (1-3 мин)",
        ),
    ]


def run_win_clean_task(key: str) -> str:
    local = os.environ.get("LOCALAPPDATA", "")
    if key == "broken_reg":
        broken = _scan_broken_registry_paths()
        if not broken:
            return "Битых записей не найдено."
        backup_dir = Path(__file__).resolve().parent / "backups"
        backup_dir.mkdir(exist_ok=True)
        for idx, subkey in enumerate({s for s, _ in broken}):
            _run_cmd(["reg", "export", f"HKCU\\{subkey}", str(backup_dir / f"reg_backup_{idx}.reg"), "/y"])
        removed = 0
        for subkey, name in broken:
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, name)
                    removed += 1
            except OSError:
                pass
        return f"Удалено записей: {removed} (бэкап в папке backups)."

    if key == "wer_dumps":
        for d in [
            r"C:\ProgramData\Microsoft\Windows\WER",
            os.path.join(local, "CrashDumps"),
            r"C:\Windows\Minidump",
        ]:
            _clear_dir_contents(d)
        return "Отчёты WER и дампы очищены."

    if key == "delivery_opt":
        _clear_dir_contents(r"C:\Windows\SoftwareDistribution\DeliveryOptimization")
        return "Кэш Delivery Optimization очищен."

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
    high_pwr = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" in pwr_out.lower() or "e9a42b02-d5df-448d-aa00-03f14749eb61" in pwr_out.lower()

    _, bcd_out = _run_cmd(["bcdedit", "/enum", "{current}"])
    bcd_ok = "disabledynamictick" in bcd_out.lower() and "yes" in bcd_out.lower()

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
            title="Отключить Dynamic Tick таймера (bcdedit)",
            impact="Ниже разброс задержки (DPC)",
            description="Фиксирует таймер ядра (`disabledynamictick yes`), снижая микрофризы и джиттер ввода.",
            needs_admin=True,
            is_applied=bcd_ok,
            status_text="Применено" if bcd_ok else "По умолчанию / нет прав",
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


def apply_perf_tweak(key: str, enable: bool) -> str:
    if key == "dvr_off":
        if enable:
            _reg_write_dword(winreg.HKEY_CURRENT_USER, r"System\GameConfigStore", "GameDVR_Enabled", 0)
            _reg_write_dword(winreg.HKEY_CURRENT_USER, r"System\GameConfigStore", "GameDVR_FSEBehaviorMode", 2)
            _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\GameDVR", "AllowGameDVR", 0)
        else:
            _reg_write_dword(winreg.HKEY_CURRENT_USER, r"System\GameConfigStore", "GameDVR_Enabled", 1)
            _reg_delete_val(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\GameDVR", "AllowGameDVR")
        return "Готово."

    if key == "mpo_off":
        if enable:
            _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode", 5)
        else:
            _reg_delete_val(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\Dwm", "OverlayTestMode")
        return "Готово (потребуется перезагрузка)."

    if key == "hags":
        _reg_write_dword(
            winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode", 2 if enable else 1
        )
        return "Готово (потребуется перезагрузка)."

    if key == "mmcss":
        games_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games"
        sys_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile"
        if enable:
            _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, games_key, "GPU Priority", 8)
            _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, games_key, "Priority", 6)
            _reg_write_sz(winreg.HKEY_LOCAL_MACHINE, games_key, "Scheduling Category", "High")
            _reg_write_sz(winreg.HKEY_LOCAL_MACHINE, games_key, "SFIO Priority", "High")
            _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, sys_key, "NetworkThrottlingIndex", 0xFFFFFFFF)
            _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, sys_key, "SystemResponsiveness", 0)
        else:
            _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, games_key, "GPU Priority", 2)
            _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, games_key, "Priority", 2)
            _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, sys_key, "NetworkThrottlingIndex", 10)
            _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, sys_key, "SystemResponsiveness", 20)
        return "Готово."

    if key == "power_plan":
        if enable:
            _run_cmd(["powercfg", "-duplicatescheme", "e9a42b02-d5df-448d-aa00-03f14749eb61"])
            code, _ = _run_cmd(["powercfg", "/setactive", "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"])
            if code != 0:
                _run_cmd(["powercfg", "/setactive", "e9a42b02-d5df-448d-aa00-03f14749eb61"])
        else:
            _run_cmd(["powercfg", "/setactive", "381b4222-f694-41f0-9685-ff5bb260df2e"])
        return "План питания обновлён."

    if key == "mouse_raw":
        if enable:
            _reg_write_sz(winreg.HKEY_CURRENT_USER, r"Control Panel\Mouse", "MouseSpeed", "0")
            _reg_write_sz(winreg.HKEY_CURRENT_USER, r"Control Panel\Mouse", "MouseThreshold1", "0")
            _reg_write_sz(winreg.HKEY_CURRENT_USER, r"Control Panel\Mouse", "MouseThreshold2", "0")
        else:
            _reg_write_sz(winreg.HKEY_CURRENT_USER, r"Control Panel\Mouse", "MouseSpeed", "1")
            _reg_write_sz(winreg.HKEY_CURRENT_USER, r"Control Panel\Mouse", "MouseThreshold1", "6")
            _reg_write_sz(winreg.HKEY_CURRENT_USER, r"Control Panel\Mouse", "MouseThreshold2", "10")
        return "Настройки мыши обновлены."

    if key == "game_mode":
        _reg_write_dword(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\GameBar", "AllowAutoGameMode", 1 if enable else 0)
        return "Игровой режим обновлён."

    if key == "bcd_timer":
        if enable:
            _run_cmd(["bcdedit", "/set", "disabledynamictick", "yes"])
            _run_cmd(["bcdedit", "/deletevalue", "useplatformclock"])
        else:
            _run_cmd(["bcdedit", "/deletevalue", "disabledynamictick"])
        return "Параметры BCD обновлены (потребуется перезагрузка)."

    if key == "vbs_off":
        val = 0 if enable else 1
        _reg_write_dword(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity", val)
        _reg_write_dword(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
            "Enabled",
            val,
        )
        return "Параметры VBS/HVCI обновлены (потребуется перезагрузка)."

    return "Неизвестная настройка."
