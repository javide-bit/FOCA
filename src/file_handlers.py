"""
file_handlers.py - Manejador unificado de formatos de archivo para FOCA.
Soporta lectura y extracción de texto de Markdown (.md), texto plano (.txt, .log), Word (.docx) y PDF (.pdf).
"""

import json
import os
import re
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile, mkdtemp
from typing import Tuple, Optional


def tiene_texto(content: str) -> bool:
    """False si el documento no tiene texto que anonimizar (p. ej. PDF escaneado o con el
    texto convertido en trazos: solo quedan los marcadores '<!-- Página N -->')."""
    sin_marcadores = re.sub(r"<!--\s*P[áa]gina\s+\d+\s*-->", "", content)
    return bool(sin_marcadores.strip())


AVISO_SIN_TEXTO = ("SIN TEXTO: el PDF no tiene capa de texto (escaneado o texto como imagen). "
                   "Conviértelo antes con KIWI (OCR) y anonimiza el .md resultante.")


def is_supported_file(filepath: str) -> bool:
    """Verifica si el archivo tiene una extensión compatible con FOCA."""
    ext = os.path.splitext(filepath)[1].lower()
    return ext in {".md", ".markdown", ".txt", ".text", ".log", ".csv", ".json", ".docx", ".pdf"}


def is_generated_output(filename: str) -> bool:
    """True para ficheros generados por FOCA que no deben reintroducirse al cargar una carpeta."""
    low = filename.lower()
    return (
        low.endswith(".anon.md")
        or low in {"informe.md", "mapping.json"}
        or low.startswith("certificado_auditoria_")
        or low.startswith("correspondencias_seudonimos_")
    )


def result_path(folder: str, original: str, contains_person: bool) -> str:
    name = os.path.basename(original)
    if contains_person:
        ext = os.path.splitext(name)[1]
        identifier = sha256(os.path.normcase(os.path.abspath(original)).encode("utf-8")).hexdigest()[:16]
        name = f"documento_{identifier}{ext}"
    return os.path.join(folder, name)


def pseudonym_export_path(output_dir: str, timestamp: str) -> Path:
    folder = Path(output_dir).resolve()
    private_dir = folder.with_name(f"{folder.name} - CORRESPONDENCIAS") if folder.name else folder / "FOCA_CORRESPONDENCIAS"
    private_dir.mkdir(exist_ok=True)
    return private_dir / f"correspondencias_seudonimos_{timestamp}.json"


def acta_result_path(folder, original, contains_person, used_paths):
    original = Path(original)
    folder = Path(folder)
    destination = folder / f"{original.stem}.anon.md"
    if contains_person or destination.resolve() in used_paths:
        identifier = sha256(os.path.normcase(str(original.resolve())).encode("utf-8")).hexdigest()[:16]
        destination = folder / f"documento_{identifier}.anon.md"
    used_paths.add(destination.resolve())
    return destination


def validate_private_path(path, output_dirs):
    path = Path(path).resolve()
    if any((parent / ".git").exists() for parent in (path, *path.parents)):
        raise ValueError("La tabla y el registro deben guardarse fuera de cualquier repositorio Git.")
    if any(path.is_relative_to(Path(folder).resolve()) for folder in output_dirs):
        raise ValueError("La tabla y el registro deben guardarse fuera de las carpetas de salida.")
    return path


def write_atomic(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(text)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def save_acta_reports(batch, output_dirs, mapping_dir=None, registry_path=None):
    output_dirs = {Path(folder).resolve() for folder in output_dirs}
    private_root = (Path(os.environ.get("LOCALAPPDATA") or Path.home() / ".local" / "state")
                    / "FOCA" / "correspondencias")
    mapping_root = validate_private_path(mapping_dir if mapping_dir else private_root, output_dirs)
    if registry_path:
        registry_path = validate_private_path(registry_path, output_dirs)
    if not mapping_dir:
        mapping_root.mkdir(parents=True, exist_ok=True)
        mapping_root = Path(mkdtemp(prefix="lote-", dir=mapping_root))
    mapping = mapping_root / "mapping.json"
    if registry_path == mapping.resolve():
        raise ValueError("El registro y la tabla deben usar rutas distintas.")
    write_atomic(mapping, json.dumps(batch.mapping, ensure_ascii=False, indent=2) + "\n")
    if registry_path:
        registry_path.parent.mkdir(parents=True, exist_ok=True)
        batch.registry.save(registry_path)
    for folder in sorted(output_dirs):
        write_atomic(folder / "informe.md", batch.report())
    return mapping


def read_document_content(filepath: str) -> Tuple[str, str]:
    """
    Lee y extrae el texto del documento según su tipo.
    Retorna una tupla: (contenido_texto, tipo_formato)
    """
    ext = os.path.splitext(filepath)[1].lower()

    # 1. Archivos basados en texto (Markdown, TXT, Log, CSV, JSON)
    if ext in {".md", ".markdown", ".txt", ".text", ".log", ".csv", ".json"}:
        for enc in ("utf-8-sig", "utf-8", "latin-1", "cp1252"):
            try:
                with open(filepath, "r", encoding=enc) as f:
                    return f.read(), "text"
            except Exception:
                continue
        raise IOError(f"No se pudo descodificar la codificación del archivo: {filepath}")

    # 2. Documentos de Microsoft Word (.docx)
    elif ext == ".docx":
        try:
            import docx
            doc = docx.Document(filepath)
            lines = []
            for p in doc.paragraphs:
                lines.append(p.text)
            for table in doc.tables:
                for row in table.rows:
                    row_text = " | ".join(cell.text.strip() for cell in row.cells)
                    lines.append(f"| {row_text} |")
            return "\n".join(lines), "docx"
        except Exception as e:
            raise IOError(f"Error al leer documento Word (.docx): {e}")

    # 3. Documentos PDF (.pdf)
    elif ext == ".pdf":
        try:
            from pypdf import PdfReader
            reader = PdfReader(filepath)
            lines = []
            for idx, page in enumerate(reader.pages):
                lines.append(f"<!-- Página {idx + 1} -->")
                text = page.extract_text() or ""
                lines.append(text)
                lines.append("")
            return "\n".join(lines), "pdf"
        except Exception as e:
            raise IOError(f"Error al leer archivo PDF (.pdf): {e}")

    else:
        raise ValueError(f"Formato no soportado: {ext}")


def save_sanitized_document(dest_path: str, content: str, original_type: str = "text") -> str:
    """
    Guarda el contenido anonimizado en la ruta de destino.
    Si el archivo original era PDF o Word y se guarda como .md/.txt, se asegura la extensión adecuada.
    """
    base, ext = os.path.splitext(dest_path)
    if ext.lower() in {".pdf", ".docx"}:
        # Los PDFs y Word procesados se exportan como Markdown (.md) conservando el formato limpio
        dest_path = base + ".md"

    os.makedirs(os.path.dirname(os.path.abspath(dest_path)), exist_ok=True)
    with open(dest_path, "w", encoding="utf-8") as f:
        f.write(content)

    return dest_path
