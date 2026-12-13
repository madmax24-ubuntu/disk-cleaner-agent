# Disk Cleaner Agent

Локальная утилита для анализа больших файлов и папок на Windows, объяснения их назначения и сортировки по уровню безопасности удаления (`SAFE` / `CAUTION` / `KEEP`).

## Запуск

Быстрый анализ (без `C:\Windows`) и генерация HTML-отчёта:
```powershell
python agent.py --skip-windows --html report.html
```

Полный анализ диска `C:` с интерактивной очисткой безопасных категорий:
```powershell
python agent.py --clean-safe
```

Или просто запустите `run.bat`.
