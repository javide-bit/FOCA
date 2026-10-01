import unittest
from sanitizer import MarkdownSanitizer


class TestMarkdownSanitizer(unittest.TestCase):
    def setUp(self):
        self.sanitizer = MarkdownSanitizer(mode="replace")

    def test_frontmatter_is_protected(self):
        # Frontmatter contains dates, hashes, and generator info that should NOT be modified
        text = (
            '---\n'
            'title: "20260517 parte 15 sobres vacios (Antequera)"\n'
            'creation_date: "D:20260519192620+02\'00\'"\n'
            'pages: 1\n'
            'sha256_pdf: "edfd9b32ef758f05b9f576832fadd2dffb6fd6b4e242f7aa3dc6f3bd67d8751f"\n'
            '---\n\n'
            'Identificado con DNI 12345678-Z y teléfono 612 345 678.'
        )
        res = self.sanitizer.sanitize(text)
        # Frontmatter stays untouched
        self.assertIn('creation_date: "D:20260519192620+02\'00\'"', res.cleaned_text)
        self.assertIn('sha256_pdf: "edfd9b32ef758f05b9f576832fadd2dffb6fd6b4e242f7aa3dc6f3bd67d8751f"', res.cleaned_text)
        # Body is sanitized
        self.assertNotIn('12345678-Z', res.cleaned_text)
        self.assertNotIn('612 345 678', res.cleaned_text)

    def test_dni_variations(self):
        text = "Documentos: 12345678-Z, 12345678Z, 12.345.678-Z, X-1234567-T y B-12345678."
        res = self.sanitizer.sanitize(text)
        self.assertNotIn("12345678-Z", res.cleaned_text)
        self.assertNotIn("12345678Z", res.cleaned_text)
        self.assertNotIn("X-1234567-T", res.cleaned_text)
        self.assertGreaterEqual(res.matches_count["Documentos de Identidad (DNI/NIE/CIF)"], 4)

    def test_filiation_and_parents(self):
        text = (
            "Identificado en vía pública LAURA GOMEZ PEREZ, nacido en MADRID el 01/01/1980, "
            "con DNI 12345678-Z, hijo de PEDRO Y MARIA, con domicilio en CALLE MAYOR 5 P01, VILLANUEVA, PROVINCIA, teléfono 612345678."
        )
        res = self.sanitizer.sanitize(text)
        self.assertNotIn("LAURA GOMEZ PEREZ", res.cleaned_text)
        self.assertNotIn("12345678-Z", res.cleaned_text)
        self.assertNotIn("PEDRO Y MARIA", res.cleaned_text)
        self.assertNotIn("CALLE MAYOR 5 P01, VILLANUEVA, PROVINCIA", res.cleaned_text)
        self.assertNotIn("612345678", res.cleaned_text)

    def test_names_mixed_caps(self):
        text = "Los asistentes fueron Ana Maria LOPEZ RUIZ, Nicolas PEREZ GOMEZ y Carlos SANCHEZ DIAZ."
        res = self.sanitizer.sanitize(text)
        self.assertNotIn("Ana Maria LOPEZ RUIZ", res.cleaned_text)
        self.assertNotIn("Nicolas PEREZ GOMEZ", res.cleaned_text)
        self.assertNotIn("Carlos SANCHEZ DIAZ", res.cleaned_text)

    def test_official_headers_not_destroyed(self):
        text = "MINISTERIO DEL INTERIOR\nDIRECCIÓN GENERAL DE LA POLICÍA\nBRIGADA LOCAL DE INFORMACIÓN"
        res = self.sanitizer.sanitize(text)
        self.assertIn("MINISTERIO DEL INTERIOR", res.cleaned_text)
        self.assertIn("DIRECCIÓN GENERAL DE LA POLICÍA", res.cleaned_text)
        self.assertIn("BRIGADA LOCAL DE INFORMACIÓN", res.cleaned_text)

    def test_email_redaction(self):
        text = "Contacta conmigo en juan.perez@empresa.com o soporte@test.es para más info."
        res = self.sanitizer.sanitize(text)
        self.assertNotIn("juan.perez@empresa.com", res.cleaned_text)
        self.assertNotIn("soporte@test.es", res.cleaned_text)
        self.assertEqual(res.matches_count["Correos Electrónicos (Emails)"], 2)

    def test_delete_mode(self):
        sanitizer_del = MarkdownSanitizer(mode="delete")
        text = "Mi correo es user@domain.com con DNI 12345678Z gracias."
        res = sanitizer_del.sanitize(text)
        self.assertNotIn("user@domain.com", res.cleaned_text)
        self.assertNotIn("12345678Z", res.cleaned_text)


if __name__ == "__main__":
    unittest.main()
