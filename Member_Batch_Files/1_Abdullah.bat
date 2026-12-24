@echo off
setlocal
cd /d "%~dp0"
title Secure Payroll System - Syed Abdullah Yaqoob

if not exist "server.py" (
    echo Put this file in the project folder, next to server.py, then run it again.
    pause
    exit /b 1
)
set "PY=.venv\Scripts\python.exe"
if not exist "%PY%" (
    echo First-time setup. This needs internet and takes a few minutes.
    py -3.12 -m venv .venv || py -3 -m venv .venv || python -m venv .venv
)
if not exist "%PY%" (
    echo Python was not found. Install Python 3.12 and run this file again.
    pause
    exit /b 1
)
"%PY%" -c "import bcrypt, cryptography, rich" >nul 2>&1 || "%PY%" -m pip install -r requirements.txt
"%PY%" -c "import bcrypt, cryptography, rich" >nul 2>&1
if errorlevel 1 (
    echo The required packages could not be installed. Check your internet connection.
    pause
    exit /b 1
)

cls
echo ==============================================================
echo   Member 1: Syed Abdullah Yaqoob
echo   Part  : Introduction, starting the system, employee login and salary slip
echo   Slides: 1 to 4
echo ==============================================================

if not exist "data\payroll.db" "%PY%" seed_data.py
echo.
echo Fresh lab data erases your earlier changes. Close any server window first.
choice /c YN /m "Start with fresh lab data"
if not errorlevel 2 "%PY%" seed_data.py --reset --yes

echo.
echo --------------------------------------------------------------
echo STEP 1: Start the server
echo    A second window opens. Leave it open.
echo    It shows the server listening on 127.0.0.1 port 5050.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
start "Payroll Server" cmd /k "%PY% server.py"
timeout /t 4 >nul


echo.
echo --------------------------------------------------------------
echo STEP 2: Log in as an employee and view a signed slip
echo    Choose 1, user ayesha, password Employee@2026
echo    Choose 1 for the profile: CNIC and bank account are masked.
echo    Choose 4 and press Enter: look for SIGNATURE VALID.
echo    Choose 0 to log out, then 0 to exit.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" client.py

echo.
echo --------------------------------------------------------------
echo STEP 3: See the whole payroll workflow
echo    HR prepares, Finance approves, the employee verifies.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" demo.py workflow

echo.
echo Finished. You can close this window.
pause
