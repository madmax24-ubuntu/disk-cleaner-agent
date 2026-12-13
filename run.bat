@echo off
chcp 65001 >nul
cd /d "%~dp0"
python agent.py --skip-windows --html report.html
if exist report.html start "" report.html
pause
