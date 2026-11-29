"""
build_exe.py - Script para compilar FOCA en un ejecutable portable independiente (FOCA.exe).
Incluye icono de la foca, soporte para Drag & Drop y todas las dependencias empaquetadas.
"""

import os
import subprocess
import sys

def build():
    app_dir = os.path.dirname(os.path.abspath(__file__))
    ico_path = os.path.join(app_dir, "foca-logo.ico")
    main_py = os.path.join(app_dir, "main.py")

    cmd = [
        sys.executable,
        "-m", "PyInstaller",
        "--noconfirm",
        "--onedir",
        "--windowed",
        "--name=FOCA",
        f"--icon={ico_path}",
        f"--add-data={app_dir}/foca-logo.ico;.",
        f"--add-data={app_dir}/foca-logo-64.png;.",
        f"--add-data={app_dir}/foca-logo-48.png;.",
        f"--add-data={app_dir}/foca-logo-32.png;.",
        f"--add-data={app_dir}/foca-logo-128.png;.",
        "--hidden-import=pypdf",
        "--hidden-import=docx",
        "--hidden-import=windnd",
        "--hidden-import=sv_ttk",
        "--collect-data=sv_ttk",
        main_py
    ]

    print("[*] Ejecutando compilación con PyInstaller...")
    print(" ".join(cmd))
    res = subprocess.run(cmd, cwd=app_dir)
    if res.returncode == 0:
        print("\n[OK] ¡Compilación finalizada con éxito!")
        print(f"El ejecutable se encuentra en: {os.path.join(app_dir, 'dist', 'FOCA', 'FOCA.exe')}")
    else:
        print("\n[!] Ocurrió un error durante la compilación.")

if __name__ == "__main__":
    build()
