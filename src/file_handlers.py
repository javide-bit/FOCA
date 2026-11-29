"""
file_handlers.py - Manejador unificado de formatos de archivo para FOCA.
Soporta lectura y extracción de texto de Markdown (.md), texto plano (.txt, .log), Word (.docx) y PDF (.pdf).
"""

import os
import re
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
