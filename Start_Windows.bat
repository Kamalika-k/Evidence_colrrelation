@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    py -3.13 -m venv .venv || py -3.12 -m venv .venv || goto error
)
if not exist ".venv\setup-readers-complete" (
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt || goto error
    ".venv\Scripts\python.exe" -m pip check || goto error
    echo ok> ".venv\setup-readers-complete"
)
".venv\Scripts\python.exe" main.py || goto error
exit /b 0
:error
echo Check Python 3.13 or 3.12, your internet connection and the error above. See README.md.
pause
exit /b 1
