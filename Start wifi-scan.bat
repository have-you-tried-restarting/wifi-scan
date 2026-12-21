@echo off
rem Double-click to start wifi-scan. Needs Python 3.9+ (python.org or the Microsoft Store).
rem pyw / pythonw run it with no console, so this window closes straight away. Quit from the app.
cd /d "%~dp0"
where pyw >nul 2>nul && (start "" pyw -3 app.py & exit /b)
where pythonw >nul 2>nul && (start "" pythonw app.py & exit /b)
where python >nul 2>nul && (start "wifi-scan" /min python app.py & exit /b)
echo Python 3 isn't installed. Get it from https://www.python.org/downloads/ (tick "Add to PATH"), then try again.
pause
