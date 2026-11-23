@echo off
setlocal
cd /d "%~dp0"
echo Interactive OFFLINE - no LLM calls; see README.md for Live.
".venv\Scripts\python.exe" -B scripts\serve_current_interactive_ui.py --config configs\interactive\dashboard_live_v12.json --manifest configs\interactive\runtime_manifest_live_repo_20261123_v1.json --port 8032
set "TH_INTERACTIVE_EXIT=%ERRORLEVEL%"
endlocal & exit /b %TH_INTERACTIVE_EXIT%
