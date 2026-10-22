@echo off

cd /d "%~dp0"

echo.
echo ==========================================
echo   ERI Network Security Analysis Agent
echo   Ollama + Llama 3.2
echo ==========================================
echo.

echo [1/4] Installing required packages...

py -m pip install --user --no-cache-dir -r requirements.txt

if errorlevel 1 (
    echo.
    echo Package installation failed.
    pause
    exit /b 1
)

echo.
echo [2/4] Checking Ollama...

REM Check whether Ollama is already listening on port 11434
netstat -ano | findstr ":11434" | findstr "LISTENING" >nul

if errorlevel 1 (
    echo.
    echo Ollama is not running.
    echo.
    echo Please open Ollama from Windows and wait a few seconds.
    echo Then run this file again.
    echo.
    pause
    exit /b 1
)

echo Ollama service is already running.
echo.

echo [3/4] Checking Llama 3.2...

ollama list | findstr /i "llama3.2" >nul

if errorlevel 1 (
    echo.
    echo Llama 3.2 is not installed.
    echo Downloading Llama 3.2...
    echo.

    ollama pull llama3.2

    if errorlevel 1 (
        echo.
        echo ERROR: Llama 3.2 download failed.
        pause
        exit /b 1
    )
)

echo Llama 3.2 is ready.
echo.

echo Testing Ollama connection...

py -c "from llm_client import test_connection; print(test_connection())"

if errorlevel 1 (
    echo.
    echo ERROR: Ollama connection test failed.
    echo.
    echo Check llm_client.py and Ollama.
    pause
    exit /b 1
)

echo.
echo Ollama + Llama 3.2 connection OK.
echo.

echo [4/4] Starting ERI Network Agent...
echo.

py -m streamlit run app.py

pause