@echo off
REM Lance le collecteur (laisser cette fenetre ouverte, Ctrl+C pour arreter proprement)
cd /d "%~dp0\.."
call .venv\Scripts\activate.bat
python -m syswatch.collector --config config.yaml
