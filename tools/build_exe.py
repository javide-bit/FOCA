"""
build_exe.py - Compila FOCA en un único ejecutable portable y autocontenido (deploy/v<versión>/FOCA.exe).
Incluye Python, Tk, dependencias (pypdf, python-docx, windnd, sv-ttk) y logos. No necesita
nada instalado ni conexión a internet en el equipo destino.
"""

import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")


def app_version() -> str:
    with open(os.path.join(SRC, "sanitizer.py"), encoding="utf-8") as f:
        return re.search(r'^APP_VERSION = "([^"]+)"', f.read(), re.M).group(1)


def build(output_dir=None):
    version = app_version()
    dist = os.path.abspath(output_dir) if output_dir else os.path.join(ROOT, "deploy", f"v{version}")
    work = os.path.join(ROOT, "tools", ".build")  # temporales de PyInstaller (fuera de git)

    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean",
        "--onefile",
        "--windowed",
        "--name=FOCA",
        f"--icon={os.path.join(SRC, 'assets', 'foca-logo.ico')}",
        f"--add-data={os.path.join(SRC, 'assets')};assets",
        f"--add-data={os.path.join(SRC, 'config')};config",
        "--hidden-import=pypdf",
        "--hidden-import=pymupdf",
        "--hidden-import=visual_pdf",
        "--hidden-import=docx",
        "--hidden-import=windnd",
        "--hidden-import=sv_ttk",
        "--collect-data=sv_ttk",
        "--collect-data=docx",  # plantillas XML que python-docx necesita en tiempo de ejecución
        # NER local (regla names_ner): spaCy carga componentes por registro, no por import directo
        "--collect-all=spacy",
        "--collect-all=thinc",
        "--collect-all=es_core_news_md",
        "--exclude-module=torch",
        "--exclude-module=tensorflow",
        "--exclude-module=onnxruntime",
        "--exclude-module=pymupdf.layout",
        f"--paths={SRC}",
        f"--distpath={dist}",
        f"--workpath={work}",
        f"--specpath={work}",
        os.path.join(SRC, "main.py"),
    ]

    print("[*] Compilando FOCA", version, "con PyInstaller...")
    res = subprocess.run(cmd, cwd=ROOT)
    if res.returncode == 0:
        print(f"\n[OK] Ejecutable portable: {os.path.join(dist, 'FOCA.exe')}")
    else:
        print("\n[!] Ocurrió un error durante la compilación.")
    sys.exit(res.returncode)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Compilar el ejecutable portable de FOCA.")
    parser.add_argument("--output-dir", help="Carpeta donde se generará FOCA.exe")
    build(parser.parse_args().output_dir)
