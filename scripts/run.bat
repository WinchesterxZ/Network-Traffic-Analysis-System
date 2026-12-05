@echo off
rem Start the NTA dashboard on Windows. Install Npcap first
rem (https://npcap.com) and run this from an Administrator prompt
rem for live capture.
setlocal
cd /d "%~dp0.." || exit /b 1
if not exist .venv\Scripts\python.exe (
  py -m venv .venv || python -m venv .venv || exit /b 1
)
.venv\Scripts\python.exe -m pip install -r requirements.txt || exit /b 1
.venv\Scripts\python.exe app.py
