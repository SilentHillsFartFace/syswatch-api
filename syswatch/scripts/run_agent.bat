@echo off
REM Lance l'agent (le collecteur doit tourner ; sinon les mesures sont mises en tampon)
cd /d "%~dp0\.."
call .venv\Scripts\activate.bat
python -m syswatch.agent --config config.yaml
