@echo off
setlocal
cd /d "%~dp0"
echo Saved benchmark v15 - 210 questions, 0 new LLM calls.
echo http://127.0.0.1:8035/results
".venv\Scripts\python.exe" -B scripts\serve_saved_study_results.py --port 8035
set "TH_RESULTS_EXIT=%ERRORLEVEL%"
endlocal & exit /b %TH_RESULTS_EXIT%
