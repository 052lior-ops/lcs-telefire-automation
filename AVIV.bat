@echo off
rem AVIV - IP management. Double-click to start.
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%~dp0AVIV.ps1"
