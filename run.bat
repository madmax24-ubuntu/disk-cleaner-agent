@echo off
chcp 65001 >nul
cd /d "%~dp0"
python agent.py --skip-windows --html report.html
if errorlevel 1 (
  echo.
  echo Произошла ошибка при сканировании.
  pause
  exit /b 1
)
if exist report.html start "" report.html
pause
