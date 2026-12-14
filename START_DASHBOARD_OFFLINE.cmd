@echo off
setlocal
cd /d "%~dp0"
set "TH_OFFLINE_PYTHON=python"
if exist ".venv\Scripts\python.exe" set "TH_OFFLINE_PYTHON=.venv\Scripts\python.exe"
echo Recovered-source review: BM25 + graph, 0 LLM calls. http://127.0.0.1:8033/
"%TH_OFFLINE_PYTHON%" -B scripts\serve_offline_workspace.py
endlocal
