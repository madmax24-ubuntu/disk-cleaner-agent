import os
from dataclasses import dataclass
from scanner import ScanItem, ScanResult

SAFE = "SAFE"
CAUTION = "CAUTION"
KEEP = "KEEP"


@dataclass
class ClassifiedItem:
    path: str
    size_bytes: int
    kind: str
    safety: str
    category: str
    explanation: str
    action_hint: str
    auto_cleanable: bool = False
    file_id: str = ""


KNOWN_TAG_RULES: dict[str, tuple[str, str, str, str, bool]] = {
    "user_temp": (
        SAFE,
        "Временные файлы",
        "Временные файлы программ и установщиков (AppData\\Local\\Temp).",
        "Безопасно очистить содержимое папки (занятые файлы будут пропущены).",
        True,
    ),
    "win_temp": (
        SAFE,
        "Системный Temp",
        "Системные временные файлы Windows.",
        "Безопасно удалить содержимое папки.",
        True,
    ),
    "win_update": (
        CAUTION,
        "Кэш Windows Update",
        "Загруженные пакеты обновлений Windows (SoftwareDistribution\\Download).",
        "Очищайте через вкладку «Мусор Windows и драйверы» (корректно управляет службой wuauserv).",
        False,
    ),
    "win_upgrade": (
        SAFE,
        "Остатки установки Windows",
        "Папка C:\\$GetCurrent с остатками обновления/сброса Windows (install.esd).",
        "Безопасно удалить, если Windows работает стабильно.",
        True,
    ),
    "win_old": (
        CAUTION,
        "Старая копия Windows (Windows.old)",
        "Резервная копия предыдущей версии Windows после обновления.",
        "Можно удалить, если откат на старую версию Windows не нужен.",
        False,
    ),
    "recycle_bin": (
        SAFE,
        "Корзина",
        "Удалённые файлы, всё ещё занимающие место в Корзине.",
        "Очистить Корзину.",
        True,
    ),
    "npm_cache": (
        SAFE,
        "Кэш npm",
        "Кэш загруженных пакетов Node.js.",
        "Удалить или выполнить `npm cache clean --force`.",
        True,
    ),
    "pip_cache": (
        SAFE,
        "Кэш pip",
        "Кэш пакетов Python pip.",
        "Удалить или выполнить `pip cache purge`.",
        True,
    ),
    "uv_cache": (
        SAFE,
        "Кэш uv",
        "Кэш пакетов Python uv.",
        "Удалить или выполнить `uv cache clean`.",
        True,
    ),
    "dot_cache": (
        CAUTION,
        "Пользовательский .cache",
        "Кэши инструментов, pip/uv/huggingface и ML-моделей (~/.cache).",
        "Откройте папку в Проводнике и проверьте содержимое перед удалением.",
        False,
    ),
    "nuget_cache": (
        SAFE,
        "Кэш NuGet",
        "Локальный кэш пакетов .NET NuGet.",
        "Удалить или выполнить `dotnet nuget locals all --clear`.",
        True,
    ),
    "pkg_cache": (
        CAUTION,
        "Package Cache",
        "Кэш установщиков Visual Studio и программ (C:\\ProgramData\\Package Cache).",
        "Удалять с осторожностью: может понадобиться при удалении/восстановлении программ.",
        False,
    ),
    "home_git": (
        CAUTION,
        "Git в корне профиля",
        "Репозиторий .git прямо в домашней папке пользователя — часто создаётся случайно.",
        "Проверить `git remote -v` и `git log`; если не нужен — удалить полностью.",
        False,
    ),
    "docker": (
        CAUTION,
        "Образ диска Docker",
        "Виртуальный диск Docker Desktop (docker_data.vhdx).",
        "Очистить через `docker system prune -a`, затем сжать через `diskpart compact vdisk`.",
        False,
    ),
    "wsl": (
        CAUTION,
        "Виртуальный диск WSL",
        "Диск Linux-подсистемы WSL (ext4.vhdx).",
        "Очистить мусор внутри WSL и сжать через `diskpart compact vdisk`.",
        False,
    ),
    "capcut": (
        CAUTION,
        "Кэш CapCut",
        "Кэш видеомонтажа, прокси-файлы и проекты CapCut.",
        "Очистить кэш через настройки CapCut или удалить ненужные проекты.",
        False,
    ),
    "playwright": (
        CAUTION,
        "Браузеры Playwright",
        "Скачанные бинарники браузеров для автотестов (ms-playwright).",
        "Можно удалить, если не запускаете автотесты; при необходимости переустановятся.",
        False,
    ),
    "vscode_data": (
        CAUTION,
        "Данные VS Code",
        "Кэш, workspaceStorage и расширения VS Code.",
        "Можно почистить CachedData/workspaceStorage вручную.",
        False,
    ),
}


def _is_critical_system_path(p_low: str) -> bool:
    windir = os.path.normpath(os.environ.get("WINDIR", r"C:\Windows")).lower()
    win_temp = os.path.join(windir, "temp")
    if p_low == windir or (p_low.startswith(windir + "\\") and not p_low.startswith(win_temp + "\\")):
        return True
    for env_key in ("ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
        base = os.environ.get(env_key, "")
        if base:
            base_low = os.path.normpath(base).lower()
            if p_low == base_low or p_low.startswith(base_low + "\\"):
                return True
    critical_markers = (
        "\\windows\\",
        "\\program files\\",
        "\\program files (x86)\\",
        "\\programdata\\",
        "\\system volume information\\",
        "\\$windows.~bt\\",
        "\\$windows.~ws\\",
        "\\recovery\\",
        "\\boot\\",
    )
    if "\\windows\\temp\\" in p_low:
        return False
    return any(marker in p_low for marker in critical_markers)


def classify_file(item: ScanItem) -> ClassifiedItem:
    p_low = os.path.normpath(item.path).lower()
    name = os.path.basename(p_low)

    if name in {"pagefile.sys", "hiberfil.sys", "swapfile.sys"}:
        return ClassifiedItem(
            path=item.path,
            size_bytes=item.size_bytes,
            kind="file",
            safety=KEEP,
            category="Системный файл Windows",
            explanation="Системный файл подкачки или гибернации Windows.",
            action_hint="Не удалять вручную (гибернацию можно отключить через `powercfg -h off`).",
        )

    if "\\$recycle.bin\\" in p_low:
        return ClassifiedItem(
            path=item.path,
            size_bytes=item.size_bytes,
            kind="file",
            safety=SAFE,
            category="Файл в Корзине",
            explanation="Уже удалённый пользователем файл, ожидающий очистки Корзины.",
            action_hint="Очистить Корзину.",
            auto_cleanable=True,
        )

    if _is_critical_system_path(p_low):
        return ClassifiedItem(
            path=item.path,
            size_bytes=item.size_bytes,
            kind="file",
            safety=KEEP,
            category="Программа / система",
            explanation="Файл в критическом системном каталоге Windows / Program Files / ProgramData.",
            action_hint="Не удалять вручную; используйте штатную деинсталляцию или очистку Windows.",
        )

    user_temp = os.path.normpath(os.environ.get("TEMP", "")).lower()
    win_temp = os.path.normpath(os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Temp")).lower()
    if (
        (user_temp and p_low.startswith(user_temp + "\\"))
        or (win_temp and p_low.startswith(win_temp + "\\"))
        or "\\appdata\\local\\temp\\" in p_low
    ):
        return ClassifiedItem(
            path=item.path,
            size_bytes=item.size_bytes,
            kind="file",
            safety=SAFE,
            category="Временный файл",
            explanation="Крупный временный файл в папке Temp.",
            action_hint="Безопасно отправить в Корзину или очистить.",
            auto_cleanable=True,
        )

    if name.endswith(".vhdx"):
        return ClassifiedItem(
            path=item.path,
            size_bytes=item.size_bytes,
            kind="file",
            safety=CAUTION,
            category="Виртуальный диск",
            explanation="Виртуальный жёсткий диск Docker/WSL/Hyper-V.",
            action_hint="Не удалять! Очистить содержимое внутри и сжать через `diskpart`.",
        )

    if name.endswith((".gguf", ".safetensors", ".bin", ".pt", ".onnx")):
        return ClassifiedItem(
            path=item.path,
            size_bytes=item.size_bytes,
            kind="file",
            safety=CAUTION,
            category="Веса нейросети",
            explanation="Файл локальной ML/LLM-модели.",
            action_hint="Удалить в Корзину, если модель больше не используется.",
        )

    if name.endswith((".log", ".pml", ".dmp", ".tmp", ".bak")):
        return ClassifiedItem(
            path=item.path,
            size_bytes=item.size_bytes,
            kind="file",
            safety=CAUTION,
            category="Лог / дамп / резервная копия",
            explanation="Крупный файл журнала, трассировки, дампа или резервной копии.",
            action_hint="Проверьте, не нужен ли файл для отладки или восстановления, перед отправкой в Корзину.",
        )

    if name.endswith((".iso", ".rar", ".zip", ".7z", ".msi", ".exe")):
        return ClassifiedItem(
            path=item.path,
            size_bytes=item.size_bytes,
            kind="file",
            safety=CAUTION,
            category="Архив / образ / установщик",
            explanation="Крупный архив, образ диска или дистрибутив программы.",
            action_hint="Отправить в Корзину, если уже распакован или установлен.",
        )

    return ClassifiedItem(
        path=item.path,
        size_bytes=item.size_bytes,
        kind="file",
        safety=KEEP if _is_critical_system_path(p_low) else CAUTION,
        category="Программа / система" if _is_critical_system_path(p_low) else "Крупный файл",
        explanation="Файл в критическом системном каталоге." if _is_critical_system_path(p_low) else "Крупный пользовательский или рабочий файл.",
        action_hint="Проверить вручную перед удалением.",
        file_id=item.file_id,
    )


def classify_dev_artifact(item: ScanItem) -> ClassifiedItem:
    if item.label == "node_modules":
        return ClassifiedItem(
            path=item.path,
            size_bytes=item.size_bytes,
            kind="dir",
            safety=CAUTION,
            category="node_modules",
            explanation="Зависимости Node.js проекта.",
            action_hint="Можно удалить в старых проектах (восстанавливается через `npm install`).",
        )
    if item.label in {".venv", "venv"}:
        return ClassifiedItem(
            path=item.path,
            size_bytes=item.size_bytes,
            kind="dir",
            safety=CAUTION,
            category="Python venv",
            explanation="Виртуальное окружение Python.",
            action_hint="Можно удалить в неактивных проектах.",
        )
    if item.label == "target":
        return ClassifiedItem(
            path=item.path,
            size_bytes=item.size_bytes,
            kind="dir",
            safety=CAUTION,
            category="Артефакт сборки (target)",
            explanation="Папка target (часто кэш Rust/Cargo, но может быть пользовательской папкой).",
            action_hint="Проверьте перед отправкой в Корзину.",
        )
    return ClassifiedItem(
        path=item.path,
        size_bytes=item.size_bytes,
        kind="dir",
        safety=SAFE,
        category=f"Кэш Python ({item.label})",
        explanation="Кэш байт-кода __pycache__.",
        action_hint="Безопасно удалить.",
        auto_cleanable=True,
    )


def _is_nested_under(path_low: str, parent_dirs: list[str]) -> bool:
    for parent in parent_dirs:
        if path_low == parent or path_low.startswith(parent + "\\"):
            return True
    return False


def classify_results(scan: ScanResult) -> dict[str, list[ClassifiedItem]]:
    grouped: dict[str, list[ClassifiedItem]] = {SAFE: [], CAUTION: [], KEEP: []}
    seen_paths: set[str] = set()
    classified_dirs: list[str] = []

    for item in scan.known_targets:
        rule = KNOWN_TAG_RULES.get(item.label)
        if rule:
            safety, cat, exp, hint, auto_clean = rule
            norm_low = os.path.normpath(item.path).lower()
            grouped[safety].append(
                ClassifiedItem(
                    path=item.path,
                    size_bytes=item.size_bytes,
                    kind=item.kind,
                    safety=safety,
                    category=cat,
                    explanation=exp,
                    action_hint=hint,
                    auto_cleanable=auto_clean,
                    file_id=item.file_id,
                )
            )
            seen_paths.add(norm_low)
            if item.kind == "dir":
                classified_dirs.append(norm_low)

    for item in scan.dev_artifacts:
        norm_low = os.path.normpath(item.path).lower()
        if norm_low not in seen_paths and not _is_nested_under(norm_low, classified_dirs):
            ci = classify_dev_artifact(item)
            ci.file_id = item.file_id
            grouped[ci.safety].append(ci)
            seen_paths.add(norm_low)
            classified_dirs.append(norm_low)

    for item in scan.large_files:
        norm_low = os.path.normpath(item.path).lower()
        if norm_low not in seen_paths and not _is_nested_under(norm_low, classified_dirs):
            ci = classify_file(item)
            ci.file_id = item.file_id
            grouped[ci.safety].append(ci)
            seen_paths.add(norm_low)

    for key in grouped:
        grouped[key].sort(key=lambda x: x.size_bytes, reverse=True)

    return grouped
