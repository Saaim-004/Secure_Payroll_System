@echo off
setlocal
cd /d "%~dp0"
title Secure Payroll System - Syeda Sukaina Zawar Jaffery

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
echo   Member 3: Syeda Sukaina Zawar Jaffery
echo   Part  : Data protection: AES encryption, tamper detection and RSA signatures
echo   Slides: 9 to 11
echo ==============================================================

echo.
echo --------------------------------------------------------------
echo TEST 1: Cryptographic functions
echo    Expected: 35 tests, OK
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" -m unittest tests.test_01_security -v

echo.
echo --------------------------------------------------------------
echo TEST 2: Database rules
echo    Expected: 14 tests, OK
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" -m unittest tests.test_02_database -v

echo.
echo --------------------------------------------------------------
echo DEMO 1: What the database stores
echo    Salaries and identity numbers appear as unreadable text.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" demo.py database

echo.
echo --------------------------------------------------------------
echo DEMO 2: AES encryption
echo    Compare the stored ciphertext with the authorised view.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" demo.py aes

echo.
echo --------------------------------------------------------------
echo DEMO 3: Tampering is detected
echo    Look for TAMPERING DETECTED.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" demo.py tamper

echo.
echo --------------------------------------------------------------
echo DEMO 4: RSA signatures
echo    A real slip is valid. A forged slip is rejected.
echo --------------------------------------------------------------
echo Press any key to run this step.
pause >nul
"%PY%" demo.py rsa

echo.
echo Finished. You can close this window.
pause
