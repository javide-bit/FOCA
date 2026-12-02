import hashlib
import os
import subprocess
import sys
import tempfile
import unittest

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
sys.path.insert(0, SRC)
from audit_report import AuditReporter
import file_handlers


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class TestAuditoria(unittest.TestCase):
    def test_hash_es_del_fichero_y_sobrevive_a_sobrescribir(self):
        with tempfile.TemporaryDirectory() as tmp:
            ruta = os.path.join(tmp, "nota.md")
            with open(ruta, "w", encoding="utf-8") as f:
                f.write("DNI 12345678Z")
            sha_antes = sha(ruta)
            res = subprocess.run([sys.executable, os.path.join(SRC, "main.py"), ruta, "--audit"],
                                 capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            cert = [f for f in os.listdir(tmp) if f.startswith("certificado_auditoria")][0]
            texto = open(os.path.join(tmp, cert), encoding="utf-8").read()
            self.assertIn(sha_antes, texto)          # hash del original ANTES de sobrescribir
            self.assertIn(sha(ruta), texto)          # hash del fichero resultante
            self.assertNotEqual(sha_antes, sha(ruta))

    def test_version_del_certificado_es_la_actual(self):
        from sanitizer import APP_VERSION
        rep = AuditReporter(mode="replace")
        self.assertIn(f"FOCA v{APP_VERSION}", rep.generate_markdown_report())


class TestPdfSinTexto(unittest.TestCase):
    def test_pdf_visual_borra_los_pixeles_y_no_copia_capas(self):
        import pymupdf as fitz
        from pathlib import Path
        from visual_pdf import redact_pdf_visual

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, result, geometry = (root / n for n in ("original.pdf", "seguro.pdf", "zonas.json"))
            with fitz.open() as document:
                page = document.new_page(width=180, height=140)
                page.insert_text((20, 44), "Texto que hay que borrar")
                page.insert_link({"kind": fitz.LINK_URI, "from": fitz.Rect(10, 20, 165, 70),
                                  "uri": "https://example.org/oculto"})
                document.embfile_add("oculto.txt", b"Adjunto que no se copia")
                document.save(source)
            geometry.write_text('{"1": [[10,20,165,70]]}', encoding="utf-8")
            redact_pdf_visual(source, result, geometry)
            with fitz.open(result) as document:
                page = document[0]
                self.assertEqual(len(page.get_images(full=True)), 1)
                self.assertEqual(document.embfile_count(), 0)
                self.assertFalse(page.get_text() or page.get_links())
                self.assertEqual(max(page.get_pixmap(clip=fitz.Rect(12, 22, 163, 68)).samples), 0)

    def test_tiene_texto(self):
        self.assertFalse(file_handlers.tiene_texto("<!-- Página 1 -->\n\n\n<!-- Página 2 -->\n"))
        self.assertTrue(file_handlers.tiene_texto("<!-- Página 1 -->\nDenuncia de Juan PEREZ GARCIA"))

    def test_pdf_escaneado_avisa_y_no_escribe_md_vacio(self):
        import fitz  # pymupdf: solo para fabricar el PDF de prueba (FOCA lee con pypdf)
        with tempfile.TemporaryDirectory() as tmp:
            pdf = os.path.join(tmp, "escaneado.pdf")
            doc = fitz.open()
            pagina = doc.new_page()
            pagina.draw_rect(fitz.Rect(50, 50, 300, 300), fill=(0, 0, 0))  # solo dibujo, sin texto
            doc.save(pdf)
            salida = os.path.join(tmp, "out")
            res = subprocess.run([sys.executable, os.path.join(SRC, "main.py"), pdf, "-o", salida, "--audit"],
                                 capture_output=True, text=True, encoding="utf-8")
            self.assertIn("SIN TEXTO", res.stdout)
            self.assertFalse(os.path.exists(os.path.join(salida, "escaneado.md")))


if __name__ == "__main__":
    unittest.main()
