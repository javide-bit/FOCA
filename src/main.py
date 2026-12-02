"""
main.py - Punto de entrada principal para FOCA (Limpiador y Anonimizador de Documentos).
Permite ejecutar en modo interfaz gráfica (GUI) o por línea de comandos (CLI).
"""

import argparse
import os
import sys
import time
from pathlib import Path
from typing import List

from sanitizer import MarkdownSanitizer, APP_VERSION
from audit_report import AuditReporter, calculate_sha256
import file_handlers


def process_cli(args):
    sanitizer = MarkdownSanitizer(
        mode=args.mode,
        mask_tag=args.mask,
        consistent_pseudonyms=(args.mode == "pseudonym")
    )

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
            for root, subdirs, files in os.walk(target):
                subdirs.sort()
                for f in sorted(files):
                    fp = os.path.normpath(os.path.join(root, f))
                    if file_handlers.is_supported_file(fp) and not file_handlers.is_generated_output(f):
                        files_to_process.append(fp)

    files_to_process = list(dict.fromkeys(str(Path(path).resolve()) for path in files_to_process))

    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    if not files_to_process:
        print("[!] No se encontraron documentos compatibles (.md, .docx, .pdf, .txt) para procesar.")
        sys.exit(1)

    print(f"🦭 FOCA v{APP_VERSION} - Iniciando procesamiento de {len(files_to_process)} documento(s)...")

    if args.output_dir:
        os.makedirs(args.output_dir, exist_ok=True)

    reporter = AuditReporter(mode=args.mode, mask=args.mask) if args.audit else None
    total_changes = 0
    sin_texto = 0
    errors = 0
    documents = []
    for fpath in files_to_process:
        sha_original = calculate_sha256(fpath)  # antes de guardar: en modo sobrescribir se pierde
        try:
            content, doc_type = file_handlers.read_document_content(fpath)
            if not file_handlers.tiene_texto(content):
                sin_texto += 1
                print(f"  [!] {fpath}: {file_handlers.AVISO_SIN_TEXTO}")
                if reporter:
                    reporter.add_entry(fpath, "", sha_original, {}, 0, status="SIN TEXTO (no anonimizado)")
                continue

            documents.append((fpath, sha_original, content, doc_type))
        except Exception as e:
            errors += 1
            print(f"  [ERROR] {fpath}: {e}")
            if reporter:
                reporter.add_entry(fpath, "", sha_original, {}, 0, status=f"Error: {e}")

    seed_path = getattr(args, "seed", None)
    registry_path = getattr(args, "registry", None)
    mapping_dir = getattr(args, "mapping_dir", None)
    output_dirs = {Path(args.output_dir or Path(path).parent).resolve() for path, *_ in documents}
    try:
        if registry_path:
            registry_path = file_handlers.validate_private_path(registry_path, output_dirs)
            protected = {Path(path).resolve() for path in files_to_process}
            if seed_path:
                protected.add(Path(seed_path).resolve())
            if registry_path in protected:
                raise ValueError("El registro debe usar un archivo distinto de los documentos y de la semilla.")
        forcing = (getattr(args, "actas", False) or seed_path or registry_path or mapping_dir
                   or getattr(args, "anonimizar_atestado", False) or getattr(args, "orgs", "anonimizar") != "anonimizar")
        batch = sanitizer.sanitize_batch(
            [content for _, _, content, _ in documents], police=True if forcing else None,
            seed_path=seed_path, registry_path=registry_path, orgs=getattr(args, "orgs", "anonimizar"),
            atestado=getattr(args, "anonimizar_atestado", False),
        )
        if batch.police_documents:
            acta_dirs = {Path(args.output_dir or Path(documents[i][0]).parent).resolve() for i in batch.police_documents}
            source_paths = set(map(Path, files_to_process))
            if any(folder / "informe.md" in source_paths for folder in acta_dirs):
                raise ValueError("informe.md está en la lista de entrada. Elige otra carpeta de salida para el lote.")
            if mapping_dir and Path(mapping_dir).resolve() / "mapping.json" in source_paths:
                raise ValueError("mapping.json está en la lista de entrada. Elige otra carpeta para la tabla privada.")
            mapping = file_handlers.save_acta_reports(batch, acta_dirs, mapping_dir, registry_path)
            print(f"[SEUDÓNIMOS] Tabla privada guardada en {mapping}")
    except (OSError, ValueError) as e:
        print(f"[ERROR] {e}")
        return 2

    used_paths = set()
    for i, ((fpath, sha_original, _, doc_type), result) in enumerate(zip(documents, batch.results)):
        try:
            total_changes += result.total_changes

            if i in batch.police_documents:
                out_path = file_handlers.acta_result_path(args.output_dir or Path(fpath).parent, fpath,
                                  result.path_contains_name(Path(fpath).stem), used_paths)
                file_handlers.write_atomic(out_path, result.cleaned_text)
                saved_path = str(out_path)
            elif args.output_dir:
                out_path = file_handlers.result_path(args.output_dir, fpath,
                                                     result.path_contains_name(os.path.basename(fpath)))
                saved_path = file_handlers.save_sanitized_document(out_path, result.cleaned_text, doc_type)
            else:
                saved_path = file_handlers.save_sanitized_document(fpath, result.cleaned_text, doc_type)

            if reporter:
                reporter.add_entry(fpath, saved_path, sha_original, result.matches_count,
                                   result.total_changes, status="OK",
                                   document_label=f"Documento {i + 1}" if i in batch.police_documents else None)

            print(f"  [OK] {fpath} ({doc_type.upper()}) -> {result.total_changes} cambios guardado en {saved_path}")
        except Exception as e:
            errors += 1
            print(f"  [ERROR] {fpath}: {e}")
            if reporter:
                is_acta = i in batch.police_documents
                reporter.add_entry(fpath, "", sha_original, {}, 0,
                                   status="Error al guardar" if is_acta else f"Error: {e}",
                                   document_label=f"Documento {i + 1}" if is_acta else None)

    if reporter:
        target_dir = args.output_dir if args.output_dir else os.path.dirname(files_to_process[0])
        ts = time.strftime("%Y%m%d_%H%M%S")
        cert_path = os.path.join(target_dir, f"certificado_auditoria_foca_{ts}.md")
        reporter.save_report(cert_path)
        print(f"\n[CERTIFICADO] Informe de auditoría SHA-256 guardado en:\n  -> {cert_path}")

    if args.export_pseudonyms and sanitizer.pseudonym_map:
        target_dir = args.output_dir if args.output_dir else os.path.dirname(files_to_process[0])
        ts = time.strftime("%Y%m%d_%H%M%S")
        pseudo_path = file_handlers.pseudonym_export_path(target_dir, ts)
        sanitizer.export_pseudonyms_json(pseudo_path)
        print(f"[SEUDÓNIMOS] Tabla de correspondencias guardada en:\n  -> {pseudo_path}")

    print(f"\n[OK] Proceso completado. Modificaciones totales: {total_changes}")
    if sin_texto:
        print(f"[AVISO] {sin_texto} documento(s) sin texto NO se han anonimizado (ver SIN TEXTO arriba).")
    return int(bool(errors))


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
            description=f"🦭 FOCA v{APP_VERSION} - Limpiador y anonimizador local de documentos (.md, .docx, .pdf, .txt)"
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
        parser.add_argument("--audit", action="store_true", help="Generar certificado de auditoría SHA-256 (RGPD)")
        parser.add_argument("--export-pseudonyms", action="store_true", help="Exportar correspondencias de seudónimos en JSON")
        parser.add_argument("--visual-regions", help="JSON con los rectángulos: {página: [[x0,y0,x1,y1], ...]}")
        parser.add_argument("--visual-output", help="Ruta del PDF nuevo con las zonas borradas de la imagen")
        parser.add_argument("--custom-words", help="Lista de palabras personalizadas a borrar separadas por comas")
        parser.add_argument("--actas", action="store_true", help="Aplicar el flujo de actas a todos los documentos del lote")
        parser.add_argument("--seed", "--semilla", help="Archivo privado JSON o TXT con las entidades conocidas")
        parser.add_argument("--registry", "--registro", help="Registro privado reutilizable del expediente en JSON")
        parser.add_argument("--mapping-dir", help="Carpeta privada para mapping.json, separada de la salida")
        parser.add_argument("--orgs", choices=["anonimizar", "conservar"], default="anonimizar",
                            help="Política de organizaciones en actas")
        parser.add_argument("--anonimizar-atestado", action="store_true", help="Ocultar el número de atestado en actas")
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
        if args.visual_regions or args.visual_output:
            if len(args.input) != 1 or not args.visual_regions or not args.visual_output:
                parser.error("Indica un solo PDF de entrada, --visual-regions y --visual-output.")
            from visual_pdf import redact_pdf_visual
            redact_pdf_visual(args.input[0], args.visual_output, args.visual_regions)
            return
        sys.exit(process_cli(args))


if __name__ == "__main__":
    main()
