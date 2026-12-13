@echo off
chcp 65001 >nul
cd /d "%~dp0"
python -u agent.py --skip-windows --html report.html --open-html --wait
if errorlevel 1 pause
