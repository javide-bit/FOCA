@echo off
chcp 65001 > nul
title FOCA - Compilador a Ejecutable Portable (.exe)
echo.
echo ======================================================
echo   🦭 FOCA v2.0 - Compilador de Binario Portable
echo   Genera un archivo FOCA.exe para distribuir en Windows
echo ======================================================
echo.

python "%~dp0build_exe.py"

echo.
pause
