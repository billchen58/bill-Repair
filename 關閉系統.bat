@echo off
cd /d "%~dp0"
python server_control.py stop
if errorlevel 1 pause
