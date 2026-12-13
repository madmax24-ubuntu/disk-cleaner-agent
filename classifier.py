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
        SAFE,
        "Кэш Windows Update",
        "Загруженные пакеты обновлений Windows.",
        "Можно очистить через «Очистку диска» или вручную.",
        True,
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
        SAFE,
        "Пользовательский .cache",
        "Кэши инструментов и ML-моделей (~/.cache).",
        "Безопасно удалить; нужные файлы скачаются повторно.",
        True,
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


def classify_file(item: ScanItem) -> ClassifiedItem:
    p_low = item.path.lower()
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

    if "\\appdata\\local\\temp\\" in p_low or "\\windows\\temp\\" in p_low:
        return ClassifiedItem(
            path=item.path,
            size_bytes=item.size_bytes,
            kind="file",
            safety=SAFE,
            category="Временный файл",
            explanation="Крупный временный файл в папке Temp.",
            action_hint="Безопасно удалить.",
            auto_cleanable=True,
        )

    if name.endswith((".log", ".pml", ".dmp", ".tmp", ".bak")):
        return ClassifiedItem(
            path=item.path,
            size_bytes=item.size_bytes,
            kind="file",
            safety=SAFE,
            category="Лог / дамп",
            explanation="Крупный файл журнала, трассировки (Procmon) или дамп памяти.",
            action_hint="Обычно безопасно удалить, если отладка завершена.",
            auto_cleanable=False,
        )

    if name.endswith((".iso", ".rar", ".zip", ".7z", ".msi", ".exe")):
        return ClassifiedItem(
            path=item.path,
            size_bytes=item.size_bytes,
            kind="file",
            safety=CAUTION,
            category="Архив / образ / установщик",
            explanation="Крупный архив, образ диска или дистрибутив программы.",
            action_hint="Удалить, если уже распакован или установлен.",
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
            action_hint="Удалить, если модель больше не используется.",
        )

    if "\\program files" in p_low or "\\windows\\" in p_low:
        return ClassifiedItem(
            path=item.path,
            size_bytes=item.size_bytes,
            kind="file",
            safety=KEEP,
            category="Программа / система",
            explanation="Файл установленного приложения, игры или Windows.",
            action_hint="Удалять только через штатную деинсталляцию программы.",
        )

    return ClassifiedItem(
        path=item.path,
        size_bytes=item.size_bytes,
        kind="file",
        safety=CAUTION,
        category="Крупный файл",
        explanation="Крупный пользовательский или рабочий файл.",
        action_hint="Проверить вручную перед удалением.",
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
    return ClassifiedItem(
        path=item.path,
        size_bytes=item.size_bytes,
        kind="dir",
        safety=SAFE,
        category=f"Артефакт сборки ({item.label})",
        explanation="Кэш компиляции или промежуточные файлы сборки.",
        action_hint="Безопасно удалить.",
        auto_cleanable=True,
    )


def classify_results(scan: ScanResult) -> dict[str, list[ClassifiedItem]]:
    grouped: dict[str, list[ClassifiedItem]] = {SAFE: [], CAUTION: [], KEEP: []}
    seen_paths: set[str] = set()

    for item in scan.known_targets:
        rule = KNOWN_TAG_RULES.get(item.label)
        if rule:
            safety, cat, exp, hint, auto_clean = rule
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
                )
            )
            seen_paths.add(item.path.lower())

    for item in scan.dev_artifacts:
        if item.path.lower() not in seen_paths:
            ci = classify_dev_artifact(item)
            grouped[ci.safety].append(ci)
            seen_paths.add(item.path.lower())

    for item in scan.large_files:
        if item.path.lower() not in seen_paths:
            ci = classify_file(item)
            grouped[ci.safety].append(ci)
            seen_paths.add(item.path.lower())

    for key in grouped:
        grouped[key].sort(key=lambda x: x.size_bytes, reverse=True)

    return grouped
