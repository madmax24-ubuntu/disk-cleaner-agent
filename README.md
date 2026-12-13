# Disk Cleaner & Windows Optimizer

Нативная Windows-утилита без сторонних зависимостей (Python 3.10+, стандартная библиотека + `tkinter`) для анализа диска, поиска дубликатов, очистки системного мусора и оптимизации Windows под минимальный инпут-лаг и стабильный FPS.

## Возможности

1. **Анализ и очистка диска**
   * Быстрый обход диска с пропуском Windows junctions/reparse points и кэшированием размеров.
   * Классификация находок (`SAFE` / `CAUTION` / `KEEP`) с пояснениями.
   * `SAFE` удаляются напрямую, а `CAUTION` и `KEEP` отправляются в **Корзину Windows** (`SHFileOperationW`).
   * Экспорт интерактивного HTML-отчёта.
2. **Поиск дубликатов**
   * Поиск точных дубликатов файлов в выбранной папке (размер -> частичный хэш -> полный SHA-256).
   * Кнопка «Выделить лишние копии» и безопасное удаление в Корзину.
3. **Мусор Windows и драйверы**
   * Очистка битых путей в реестре (`MuiCache`, `AppCompatFlags`) с автоматическим `.reg`-бэкапом в `backups/`.
   * Отчёты об ошибках (`WER`, `CrashDumps`, `Minidump`), кэш эскизов Проводника, логи `CBS/DISM/Panther`, кэш обновлений и Delivery Optimization, `Prefetch`.
   * Удаление старых неиспользуемых драйверов (`pnputil /delete-driver` без `/force`), очистка WinSxS и отключение Reserved Storage.
4. **Оптимизация FPS и инпут-лага**
   * Создание точки восстановления Windows в 1 клик.
   * Отключение `GameDVR`, `MPO` (`OverlayTestMode=5`), `USB Selective Suspend`, `Core Parking`, `Nagle/TCPNoDelay`, `DiagTrack`, `VBS/HVCI`, акселерации мыши 1:1.
   * Включение `HAGS`, `Game Mode`, игровых приоритетов `MMCSS`, высокопроизводительного плана питания, `disabledynamictick` + `tscsyncpolicy Enhanced`.
   * Отображение текущего статуса каждой настройки и возможность отката.

## Запуск

Двойной клик по `run.bat` или из терминала:
```powershell
python gui.py
```

CLI-режим:
```powershell
python agent.py --skip-windows --html report.html --interactive
```

## Тесты

```powershell
python -m unittest discover -s tests -v
```
