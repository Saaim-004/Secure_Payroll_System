@echo off
setlocal
cd /d "%~dp0"
title Secure Payroll System - Muhammad Saaim Iqbal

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
echo   Member 5: Muhammad Saaim Iqbal
echo   Part  : Automation: scheduler, audit log and automated testing
echo   Slides: 15 to 17
echo ==============================================================

echo.
echo --------------------------------------------------------------
echo TEST 1: Audit log
echo    Expected: 9 tests, OK
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" -m unittest tests.test_08_audit -v

echo.
echo --------------------------------------------------------------
echo TEST 2: Scheduler
echo    Expected: 14 tests, OK
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" -m unittest tests.test_09_scheduler -v

echo.
echo --------------------------------------------------------------
echo TEST 3: End to end
echo    Expected: 10 tests, OK
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" -m unittest tests.test_10_end_to_end -v

echo.
echo --------------------------------------------------------------
echo DEMO 1: The 23rd of month rule
echo    Shows the 22nd, 23rd and 24th, and the duplicate guard.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" demo.py scheduler

if not exist "data\payroll.db" "%PY%" seed_data.py
echo.
echo Fresh lab data erases your earlier changes. Close any server window first.
choice /c YN /m "Start with fresh lab data"
if not errorlevel 2 "%PY%" seed_data.py --reset --yes

echo.
echo --------------------------------------------------------------
echo DEMO 2: Scheduler status
echo    Shows payroll day 23 and the next run.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" scheduler.py status

echo.
echo --------------------------------------------------------------
echo DEMO 3: Trigger it twice
echo    With fresh data: first BATCH_CREATED, then SKIPPED_DUPLICATE.
echo    If this month already exists, both are skipped.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" scheduler.py trigger
"%PY%" scheduler.py trigger

echo.
echo --------------------------------------------------------------
echo ALL TESTS: the whole project
echo    Expected: 213 tests run, 213 passed. About 90 seconds.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" run_tests.py -q

echo.
echo Finished. You can close this window.
pause
