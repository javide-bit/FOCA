"""
audit_report.py - Módulo para generación de certificados e informes de auditoría y cumplimiento (RGPD/LOPD).
Calcula hashes criptográficos SHA-256 de integridad antes y después del procesamiento.
"""

import hashlib
import os
import time
from dataclasses import dataclass
from typing import Dict, List, Optional

from sanitizer import APP_VERSION


def calculate_sha256(filepath: str) -> str:
    """Calcula el hash SHA-256 de un archivo en disco."""
    if not os.path.exists(filepath):
        return "ARCHIVO_NO_ENCONTRADO"
    sha = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha.update(chunk)
        return sha.hexdigest()
    except Exception as e:
        return f"ERROR_HASH_{e}"


def _corto(sha: str) -> str:
    """Hash abreviado para la tabla; deja tal cual los marcadores ('-', errores)."""
    return f"{sha[:16]}..." if len(sha) == 64 else sha


@dataclass
class FileAuditEntry:
    original_path: str
    output_path: str
    sha256_original: str
    sha256_cleaned: str
    total_redactions: int
    matches_breakdown: Dict[str, int]
    status: str = "OK"


class AuditReporter:
    def __init__(self, mode: str, mask: Optional[str] = None):
        self.mode = mode
        self.mask = mask
        self.start_timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        self.entries: List[FileAuditEntry] = []

    def add_entry(self, original_path: str, output_path: str, sha256_original: str,
                  res_matches: Dict[str, int], total_changes: int, status: str = "OK",
                  *, document_label: Optional[str] = None):
        """sha256_original: hash del fichero original calculado ANTES de guardar
        (en modo sobrescribir el original ya no existe cuando se llama aquí)."""
        sha_orig = sha256_original
        sha_clean = calculate_sha256(output_path) if output_path else "-"
        self.entries.append(FileAuditEntry(
            original_path=document_label or original_path,
            output_path=f"{document_label}.anon.md" if document_label and output_path else output_path,
            sha256_original=sha_orig,
            sha256_cleaned=sha_clean,
            total_redactions=total_changes,
            matches_breakdown=dict(res_matches),
            status=status
        ))

    def generate_markdown_report(self) -> str:
        total_files = len(self.entries)
        total_redactions = sum(e.total_redactions for e in self.entries)
        global_breakdown: Dict[str, int] = {}
        for e in self.entries:
            for k, v in e.matches_breakdown.items():
                global_breakdown[k] = global_breakdown.get(k, 0) + v

        lines = [
            f"# 🛡️ Certificado de Auditoría y Anonimización - FOCA v{APP_VERSION}",
            "",
            "> FOCA procesa el documento en local. Este informe registra los cambios de las reglas activas y las huellas SHA-256 de los archivos.",
            "> La cobertura de los datos sensibles requiere revisar el resultado.",
            "",
            "---",
            "",
            "## 📌 Resumen General de la Operación",
            f"- **Fecha y Hora de Ejecución**: `{self.start_timestamp}`",
            f"- **Modo de Procesamiento**: `{self.mode}`" + (f" (Máscara: `{self.mask}`)" if self.mask else ""),
            f"- **Archivos Procesados**: `{total_files}`",
            f"- **Cambios registrados**: `{total_redactions}`",
            "",
            "### 📊 Desglose de cambios por regla",
            "| Regla | Ocurrencias procesadas |",
            "|---|---|",
        ]

        if global_breakdown:
            for cat, cnt in sorted(global_breakdown.items(), key=lambda x: x[1], reverse=True):
                lines.append(f"| **{cat}** | `{cnt}` |")
        else:
            lines.append("| *Sin cambios registrados* | `0` |")

        lines.extend([
            "",
            "---",
            "",
            "## 🔒 Trazabilidad e Integridad Criptográfica (SHA-256)",
            "A continuación se detalla la huella digital inmutable de cada archivo antes y después de la anonimización:",
            "",
            "| Archivo Original | Hash SHA-256 Original | Hash SHA-256 Limpio | Modificaciones |",
            "|---|---|---|---|",
        ])

        for e in self.entries:
            orig_name = os.path.basename(e.original_path)
            lines.append(
                f"| `{orig_name}` | `{_corto(e.sha256_original)}` | `{_corto(e.sha256_cleaned)}` | **{e.total_redactions}** |"
            )

        lines.extend([
            "",
            "### 🔍 Detalle Completo de Hashes SHA-256",
            "```text",
        ])
        for e in self.entries:
            lines.append(f"ORIGINAL: {e.original_path}")
            lines.append(f"  SHA-256: {e.sha256_original}")
            lines.append(f"RESULTADO: {e.output_path}")
            lines.append(f"  SHA-256: {e.sha256_cleaned}")
            lines.append(f"  CAMBIOS: {e.total_redactions} | ESTADO: {e.status}")
            lines.append("")
        lines.append("```")

        lines.extend([
            "",
            "---",
            f"*Informe generado automáticamente por FOCA v{APP_VERSION} - Limpiador y Anonimizador Local de Documentos.*"
        ])

        return "\n".join(lines)

    def save_report(self, dest_path: str) -> str:
        md = self.generate_markdown_report()
        with open(dest_path, "w", encoding="utf-8") as f:
            f.write(md)
        return dest_path
