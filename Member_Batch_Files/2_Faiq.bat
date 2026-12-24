@echo off
setlocal
cd /d "%~dp0"
title Secure Payroll System - Muhammad Faiq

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
echo   Member 2: Muhammad Faiq
echo   Part  : Login security, role permissions and payroll approval
echo   Slides: 5 to 8
echo ==============================================================

echo.
echo --------------------------------------------------------------
echo TEST 1: Passwords, OTP and lockout
echo    Expected: 31 tests, OK
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" -m unittest tests.test_03_authentication -v

echo.
echo --------------------------------------------------------------
echo TEST 2: Role permissions
echo    Expected: 27 tests, OK
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" -m unittest tests.test_04_rbac -v

echo.
echo --------------------------------------------------------------
echo TEST 3: Salary calculation, approval and signing
echo    Expected: 44 tests, OK
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" -m unittest tests.test_05_payroll -v

echo.
echo --------------------------------------------------------------
echo DEMO 1: Login protection
echo    Look for OTP_EXPIRED and ACCOUNT_LOCKED. REFUSED is good here.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" demo.py auth

echo.
echo --------------------------------------------------------------
echo DEMO 2: The server enforces roles
echo    Look at the table of allowed and DENIED.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" demo.py rbac

echo.
echo --------------------------------------------------------------
echo DEMO 3: Payroll approval
echo    HR prepares, Finance approves, the signature is VALID.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" demo.py workflow

if not exist "data\payroll.db" "%PY%" seed_data.py
echo.
echo Fresh lab data erases your earlier changes. Close any server window first.
choice /c YN /m "Start with fresh lab data"
if not errorlevel 2 "%PY%" seed_data.py --reset --yes

echo.
echo --------------------------------------------------------------
echo LIVE RUN: server and client
echo    A server window opens. One-time codes appear there.
echo    Lockout: bilal with a wrong password 3 times.
echo    HR: hina.hr / HrOfficer@2026, then 11, month 2026-11, yes. Repeat 11 to see it refused.
echo    Finance: omar.fin / Finance@2026, then 4, your batch number, yes.
echo    Then 11 to unlock bilal and 12 for the audit log.
echo    Choose 0 to log out, and 0 again to exit.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
start "Payroll Server" cmd /k "%PY% server.py"
timeout /t 4 >nul
"%PY%" client.py

echo.
echo Finished. You can close this window.
pause
