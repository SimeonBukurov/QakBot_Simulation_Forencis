@echo off
cd /d "%~dp0"
py -m pip install -r requirements.txt
py main.py --demo --seed 2026
pause
