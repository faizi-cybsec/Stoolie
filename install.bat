@echo off
echo Installing Stoolie...
py -m pip install . -q
if %ERRORLEVEL% neq 0 (
    echo [FAILED] Stoolie was not installed.
    pause
    exit /b 1
)
echo [OK] Stoolie installed. Run: stoolie scan ^<path^>
pause
