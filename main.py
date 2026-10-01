"""
main.py - Punto de entrada principal para el Limpiador de Markdown.
Permite ejecutar en modo interfaz gráfica (GUI) o por línea de comandos (CLI).
"""

import argparse
import os
import sys
from typing import List

from sanitizer import MarkdownSanitizer


def process_cli(args):
    sanitizer = MarkdownSanitizer(mode=args.mode, mask_tag=args.mask)

    if args.disable:
        for r_id in args.disable:
            sanitizer.set_rule_enabled(r_id, False)

    if args.custom_words:
        sanitizer.set_custom_words(args.custom_words.split(","))

    files_to_process: List[str] = []

    for target in args.input:
        if os.path.isfile(target) and target.lower().endswith(".md"):
            files_to_process.append(target)
        elif os.path.isdir(target):
            for root, _, files in os.walk(target):
                for f in files:
                    if f.lower().endswith(".md"):
                        files_to_process.append(os.path.join(root, f))

    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass

    if not files_to_process:
        print("[!] No se encontraron archivos Markdown (.md) para procesar.")
        sys.exit(1)

    print(f"[i] Encontrados {len(files_to_process)} archivo(s) Markdown.")

    if args.output_dir:
        os.makedirs(args.output_dir, exist_ok=True)

    total_changes = 0
    for fpath in files_to_process:
        try:
            with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()

            result = sanitizer.sanitize(content)
            total_changes += result.total_changes

            if args.output_dir:
                out_path = os.path.join(args.output_dir, os.path.basename(fpath))
            else:
                out_path = fpath

            with open(out_path, "w", encoding="utf-8") as f:
                f.write(result.cleaned_text)

            print(f"  [OK] {fpath} -> {result.total_changes} cambios")
        except Exception as e:
            print(f"  [ERROR] {fpath}: {e}")

    print(f"\n[OK] Proceso completado. Modificaciones totales: {total_changes}")


def main():
    if len(sys.argv) == 1 or (len(sys.argv) == 2 and sys.argv[1] == "--gui"):
        from gui import launch_gui
        launch_gui()
    else:
        parser = argparse.ArgumentParser(description="Limpiador y anonimizador local de archivos Markdown (.md)")
        parser.add_argument("input", nargs="+", help="Archivos .md o carpetas a procesar")
        parser.add_argument("-o", "--output-dir", help="Carpeta de salida (si se omite, sobrescribe)")
        parser.add_argument("-m", "--mode", choices=["replace", "delete"], default="replace", help="Modo de limpieza")
        parser.add_argument("--mask", help="Texto de reemplazo uniforme (ej: '[CONFIDENCIAL]')")
        parser.add_argument("--custom-words", help="Lista de palabras personalizadas a borrar separadas por comas")
        parser.add_argument(
            "--disable",
            nargs="+",
            help="Desactivar reglas (dni_nie_cif, filiation_names, parents_names, addresses, birth_details, names_caps, email, phone, ip_address, credit_card, api_key_token, html_comments, yaml_frontmatter)",
        )
        
        args = parser.parse_args()
        process_cli(args)


if __name__ == "__main__":
    main()
