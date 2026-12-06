@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Python virtual environment not found: .venv\Scripts\python.exe
    echo Follow GUIDE.md to create/install the project environment first.
    pause
    exit /b 1
)

if not exist "C:\Program Files\Suricata\suricata.exe" (
    echo [ERROR] Suricata not found at C:\Program Files\Suricata\suricata.exe
    pause
    exit /b 1
)

if not exist "C:\Windows\System32\Npcap\wpcap.dll" (
    echo [ERROR] Npcap was not found. Install Npcap before starting the sensor.
    pause
    exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\start_lab.ps1"
if errorlevel 1 (
    echo [ERROR] Lab launcher did not finish successfully. See the message above.
)

echo.
echo Dashboard and sensor run in separate windows. Stop each with Ctrl+C.
pause
