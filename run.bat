@echo off
REM Quick launcher for Windows — double-click or run from terminal
cd /d "%~dp0"
python main.py
if errorlevel 1 (
    echo.
    echo Failed to start. Make sure Python 3.8+ is installed and in PATH.
    pause
)
