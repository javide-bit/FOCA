@echo off
title Limpiador de Archivos Markdown (Local)
echo Iniciando aplicacion local de limpieza de Markdown...
python "%~dp0main.py"
if %errorlevel% neq 0 (
    echo.
    echo Ocurrio un error al ejecutar la aplicacion. Asegurate de tener Python instalado.
    pause
)
