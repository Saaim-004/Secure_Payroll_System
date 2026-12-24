@echo off
setlocal
cd /d "%~dp0"
title Secure Payroll System - Rabeet Ur Rehman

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
echo   Member 4: Rabeet Ur Rehman
echo   Part  : Attacks and network checks: SQL injection, Nmap, Wireshark
echo   Slides: 12 to 14
echo ==============================================================

echo.
echo --------------------------------------------------------------
echo TEST 1: SQL injection defences
echo    Expected: 11 tests, OK
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" -m unittest tests.test_06_sql_injection -v

echo.
echo --------------------------------------------------------------
echo TEST 2: Encrypted and plaintext transport
echo    Expected: 18 tests, OK
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" -m unittest tests.test_07_transport -v

echo.
echo --------------------------------------------------------------
echo DEMO 1: SQL injection, weak version and safe version
echo    The attack works on v1 and fails on v2. Lab data only.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" sqli_demo.py

echo.
echo --------------------------------------------------------------
echo DEMO 2: What travels over the network
echo    Plaintext is readable. Encrypted traffic is not.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" demo.py transport

echo.
echo --------------------------------------------------------------
echo DEMO 3: Open ports before and after hardening
echo    This is a Python check, not Nmap.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" demo.py ports

if not exist "data\payroll.db" "%PY%" seed_data.py
echo.
echo Fresh lab data erases your earlier changes. Close any server window first.
choice /c YN /m "Start with fresh lab data"
if not errorlevel 2 "%PY%" seed_data.py --reset --yes


echo.
echo --------------------------------------------------------------
echo NMAP 1: Before hardening
echo    A server window opens with the lab plaintext port.
echo    Expected: 5050 and 5051 open.
echo    Only scan your own computer, 127.0.0.1.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
start "Payroll Server LAB" cmd /k "%PY% server.py --lab-insecure"
timeout /t 4 >nul
where nmap >nul 2>&1 && nmap -sT -Pn -p 5050,5051 127.0.0.1 || echo Nmap did not run. Install it, see docs\NMAP_GUIDE.md.

echo.
echo --------------------------------------------------------------
echo WIRESHARK 1: Plaintext
echo    In Wireshark, capture the loopback adapter with filter tcp port 5051.
echo    Start the capture, then press a key here.
echo    Then use Follow TCP Stream: the password is readable.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" demo.py traffic --mode plaintext

echo.
echo --------------------------------------------------------------
echo NMAP 2: After hardening
echo    FIRST close the Payroll Server LAB window.
echo    A normal server opens. Expected: 5050 open, 5051 closed.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
start "Payroll Server" cmd /k "%PY% server.py"
timeout /t 4 >nul
where nmap >nul 2>&1 && nmap -sT -Pn -p 5050,5051 127.0.0.1 || echo Nmap did not run. Install it, see docs\NMAP_GUIDE.md.

echo.
echo --------------------------------------------------------------
echo WIRESHARK 2: Encrypted
echo    Change the capture filter to tcp port 5050 and start again.
echo    The traffic is unreadable.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" demo.py traffic --mode secure

echo.
echo Finished. You can close this window.
pause
