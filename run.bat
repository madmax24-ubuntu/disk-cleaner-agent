@echo off
chcp 65001 >nul
cd /d "%~dp0"
python -u agent.py --skip-windows --html report.html 2> last_run.log
if errorlevel 1 goto err
if exist report.html start "" report.html
goto end
:err
echo.
echo Error occurred. See last_run.log:
type last_run.log
:end
echo.
pause
