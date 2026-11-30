@echo off
REM Installation : environnement virtuel + dependances (Python 3.10+ requis)
cd /d "%~dp0\.."
if not exist .venv (
    py -3 -m venv .venv || goto :error
)
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt || goto :error
pip install -e . --no-deps || goto :error
echo.
echo Installation terminee. Lancer : scripts\run_collector.bat puis scripts\run_agent.bat
exit /b 0
:error
echo Echec de l'installation.
exit /b 1
