@echo off
rem Starts the SOC backend as Administrator in DEV MODE (test scenarios, malware demo, resets).
rem For testing and demos only. Use run_backend_admin.bat for normal use.

fltmc >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

if not exist "%~dp0.venv\Scripts\python.exe" (
    echo Python environment not found: %~dp0.venv
    echo Set it up once from the repository folder:
    echo   python -m venv .venv
    echo   .venv\Scripts\python.exe -m pip install -r backend\requirements.txt
    pause
    exit /b 1
)

cd /d "%~dp0backend"
set SOC_DEV_MODE=1
rem Claude reviews incidents the rules can't settle. Needs ANTHROPIC_API_KEY set as a Windows user variable.
set SOC_LLM_TRIAGE=auto
echo DEV MODE - Dashboard: http://127.0.0.1:8000/app/
"%~dp0.venv\Scripts\python.exe" -m uvicorn api:app --host 127.0.0.1 --port 8000
pause
