@echo off
chcp 65001 >nul
cd /d "%~dp0"
python -u agent.py --skip-windows --html report.html --interactive
if errorlevel 1 pause
