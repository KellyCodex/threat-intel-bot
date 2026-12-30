@echo off
title Threat Bot demo
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python is not installed. Get Python 3 from the Microsoft Store, then try again.
  pause
  exit /b 1
)
python -m threatbot run --demo --slack --open
echo.
pause
