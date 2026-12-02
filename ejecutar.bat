@echo off
chcp 65001 > nul
title FOCA - Limpiador y Anonimizador de Archivos Markdown
echo.
echo  ======================================================
echo   🦭 FOCA v2.2 - Limpiador y Anonimizador de Markdown
echo   100%% Local, Privado y Seguro (Sin conexion a Internet)
echo  ======================================================
echo.
echo Iniciando aplicacion...

python "%~dp0src\main.py"

if %errorlevel% neq 0 (
    echo.
    echo [!] Ocurrio un error al ejecutar la aplicacion.
    echo Asegurate de tener Python instalado y accesible en tu PATH.
    pause
)
