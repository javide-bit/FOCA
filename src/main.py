"""
main.py - Punto de entrada principal para FOCA (Limpiador y Anonimizador de Documentos).
Permite ejecutar en modo interfaz gráfica (GUI) o por línea de comandos (CLI).
"""

import argparse
import os
import sys
import time
from typing import List

from sanitizer import MarkdownSanitizer
from audit_report import AuditReporter
import file_handlers


def process_cli(args):
    sanitizer = MarkdownSanitizer(
        mode=args.mode,
        mask_tag=args.mask,
        consistent_pseudonyms=(args.mode == "pseudonym")
    )

    if args.preset:
        sanitizer.apply_preset(args.preset)

    if args.disable:
        for r_id in args.disable:
            sanitizer.set_rule_enabled(r_id, False)

    if args.enable:
        for r_id in args.enable:
            sanitizer.set_rule_enabled(r_id, True)

    if args.custom_words:
        sanitizer.set_custom_words(args.custom_words.split(","))

    files_to_process: List[str] = []

    for target in args.input:
        target = os.path.normpath(target)
        if os.path.isfile(target) and file_handlers.is_supported_file(target):
            files_to_process.append(target)
        elif os.path.isdir(target):
            for root, _, files in os.walk(target):
                for f in files:
                    fp = os.path.normpath(os.path.join(root, f))
                    if file_handlers.is_supported_file(fp):
                        files_to_process.append(fp)

    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    if not files_to_process:
        print("[!] No se encontraron documentos compatibles (.md, .docx, .pdf, .txt) para procesar.")
        sys.exit(1)

    print(f"🦭 FOCA v2.1 - Iniciando procesamiento de {len(files_to_process)} documento(s)...")

    if args.output_dir:
        os.makedirs(args.output_dir, exist_ok=True)

    reporter = AuditReporter(mode=args.mode, mask=args.mask) if args.audit else None
    total_changes = 0

    for fpath in files_to_process:
        try:
            content, doc_type = file_handlers.read_document_content(fpath)
            result = sanitizer.sanitize(content)
            total_changes += result.total_changes

            if args.output_dir:
                out_path = os.path.join(args.output_dir, os.path.basename(fpath))
            else:
                out_path = fpath

            saved_path = file_handlers.save_sanitized_document(out_path, result.cleaned_text, doc_type)

            if reporter:
                reporter.add_entry(
                    original_path=fpath,
                    output_path=saved_path,
                    original_content=content,
                    cleaned_content=result.cleaned_text,
                    res_matches=result.matches_count,
                    total_changes=result.total_changes,
                    status="OK"
                )

            print(f"  [OK] {fpath} ({doc_type.upper()}) -> {result.total_changes} cambios guardado en {saved_path}")
        except Exception as e:
            print(f"  [ERROR] {fpath}: {e}")
            if reporter:
                reporter.add_entry(
                    original_path=fpath,
                    output_path="",
                    original_content="",
                    cleaned_content="",
                    res_matches={},
                    total_changes=0,
                    status=f"Error: {e}"
                )

    if reporter:
        target_dir = args.output_dir if args.output_dir else os.path.dirname(files_to_process[0])
        ts = time.strftime("%Y%m%d_%H%M%S")
        cert_path = os.path.join(target_dir, f"certificado_auditoria_foca_{ts}.md")
        reporter.save_report(cert_path)
        print(f"\n[CERTIFICADO] Informe de auditoría SHA-256 guardado en:\n  -> {cert_path}")

    if args.export_pseudonyms and sanitizer.pseudonym_map:
        target_dir = args.output_dir if args.output_dir else os.path.dirname(files_to_process[0])
        ts = time.strftime("%Y%m%d_%H%M%S")
        pseudo_path = os.path.join(target_dir, f"correspondencias_seudonimos_{ts}.json")
        sanitizer.export_pseudonyms_json(pseudo_path)
        print(f"[SEUDÓNIMOS] Tabla de correspondencias guardada en:\n  -> {pseudo_path}")

    print(f"\n[OK] Proceso completado. Modificaciones totales: {total_changes}")


def main():
    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    if len(sys.argv) == 1 or (len(sys.argv) == 2 and sys.argv[1] == "--gui"):
        from gui import launch_gui
        launch_gui()
    else:
        parser = argparse.ArgumentParser(
            description="🦭 FOCA v2.1 - Limpiador y anonimizador local de documentos (.md, .docx, .pdf, .txt)"
        )
        parser.add_argument("input", nargs="+", help="Documentos (.md, .docx, .pdf, .txt) o carpetas a procesar")
        parser.add_argument("-o", "--output-dir", help="Carpeta de salida (si se omite, sobrescribe)")
        parser.add_argument(
            "-m", "--mode",
            choices=["replace", "pseudonym", "delete"],
            default="replace",
            help="Modo: replace (etiquetas), pseudonym (coherencia PERSONA_1...), delete (borrado)"
        )
        parser.add_argument("--mask", help="Texto de reemplazo uniforme (ej: '[CONFIDENCIAL]' o '████████')")
        parser.add_argument(
            "--preset",
            choices=["recommended", "maximum", "basic", "electoral_police"],
            help="Aplicar perfil rápido de reglas preconfigurado"
        )
        parser.add_argument("--audit", action="store_true", help="Generar certificado de auditoría SHA-256 (RGPD)")
        parser.add_argument("--export-pseudonyms", action="store_true", help="Exportar correspondencias de seudónimos en JSON")
        parser.add_argument("--custom-words", help="Lista de palabras personalizadas a borrar separadas por comas")
        parser.add_argument(
            "--disable",
            nargs="+",
            help="Desactivar reglas específicas por ID",
        )
        parser.add_argument(
            "--enable",
            nargs="+",
            help="Activar reglas específicas por ID",
        )

        args = parser.parse_args()
        process_cli(args)


if __name__ == "__main__":
    main()
