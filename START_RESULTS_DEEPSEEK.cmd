@echo off
setlocal
cd /d "%~dp0"
echo Saved DeepSeek paired results - 0 new API calls.
echo http://127.0.0.1:8035/results
".venv\Scripts\python.exe" -B scripts\serve_saved_study_results.py --port 8035
set "TH_RESULTS_EXIT=%ERRORLEVEL%"
endlocal & exit /b %TH_RESULTS_EXIT%
