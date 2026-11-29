import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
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

    def test_iban_redaction(self):
        text = "Cuenta ES12 3456 7890 12 3456789012 y otra ES9820385778983000760234 para cobro."
        res = self.sanitizer.sanitize(text)
        self.assertNotIn("ES12 3456 7890 12 3456789012", res.cleaned_text)
        self.assertNotIn("ES9820385778983000760234", res.cleaned_text)
        self.assertGreaterEqual(res.matches_count["Cuentas Bancarias (IBAN)"], 2)

    def test_ssn_redaction(self):
        text = "Afiliación NUSS: 28 12345678 40 en régimen general."
        res = self.sanitizer.sanitize(text)
        self.assertNotIn("28 12345678 40", res.cleaned_text)
        self.assertIn("[SSN_ELIMINADO]", res.cleaned_text)

    def test_license_plate_redaction(self):
        text = "Vehículo implicado con matrícula 1234 BCD y vehículo M-5678-ZX."
        res = self.sanitizer.sanitize(text)
        self.assertNotIn("1234 BCD", res.cleaned_text)
        self.assertNotIn("M-5678-ZX", res.cleaned_text)
        self.assertEqual(res.matches_count["Matrículas de Vehículos"], 2)

    def test_consistent_pseudonyms(self):
        san = MarkdownSanitizer(mode="pseudonym")
        text = (
            "El testigo Ana Maria LOPEZ RUIZ declaró contra Carlos SANCHEZ DIAZ. "
            "Más tarde, Ana Maria LOPEZ RUIZ reiteró su testimonio."
        )
        res = san.sanitize(text)
        self.assertNotIn("Ana Maria LOPEZ RUIZ", res.cleaned_text)
        self.assertNotIn("Carlos SANCHEZ DIAZ", res.cleaned_text)
        # Ambas menciones de Ana Maria deben tener el mismo seudónimo [PERSONA_1]
        self.assertEqual(res.cleaned_text.count("[PERSONA_1]"), 2)
        self.assertEqual(res.cleaned_text.count("[PERSONA_2]"), 1)
        self.assertIn("Ana Maria LOPEZ RUIZ", res.pseudonym_map)

    # --- Fugas detectadas con una denuncia real (DENUNCIA TIPO.pdf) ---
    def test_domicilio_partido_en_dos_lineas(self):
        text = ("con domicilio en Calle De\nFraga, Nº 5, P01 A, de Madrid, teléfono 666897125. \n"
                "-- Que ha sido previamente informado")
        res = self.sanitizer.sanitize(text)
        for fuga in ("Fraga", "Nº 5", "P01 A"):
            self.assertNotIn(fuga, res.cleaned_text)
        self.assertIn("-- Que ha sido previamente informado", res.cleaned_text)

    def test_direccion_en_el_relato(self):
        text = ("en Vía publica urbana, Calle De Fraga, Número 5, Piso\nP01 A , de Madrid.\n"
                "denunciar los hechos ocurrido en Calle De Fraga, entre las 20:25 horas y 20:51.")
        res = self.sanitizer.sanitize(text)
        for fuga in ("Fraga", "Número 5", "P01 A"):
            self.assertNotIn(fuga, res.cleaned_text)
        self.assertIn("entre las 20:25 horas", res.cleaned_text)

    def test_fecha_nacimiento_con_coma_y_dia(self):
        res = self.sanitizer.sanitize("nacido en Ucrania, el día 07/10/1963, hijo de Semen y Maria,")
        self.assertNotIn("07/10/1963", res.cleaned_text)

    def test_numeros_de_agente_y_poliza(self):
        text = ("el Policía con C.P 132.048 y Policía en Prácticas con C.P. 152.278 se hacen cargo\n"
                "Instructor: 152278 Atestado nº: 24879/26\n"
                "con MUTUAMDRILEÑA, con póliza de seguro 4970038, sin que hayan podido tasar")
        res = self.sanitizer.sanitize(text)
        for fuga in ("132.048", "152.278", "152278", "4970038"):
            self.assertNotIn(fuga, res.cleaned_text)
        self.assertIn("Atestado nº: 24879/26", res.cleaned_text)  # referencia del caso: se conserva

    def test_organismo_en_mayusculas_no_es_persona(self):
        res = self.sanitizer.sanitize("se remite al ARCHIVO DE LAS DEPENDENCIAS, conforme a lo previsto")
        self.assertIn("ARCHIVO DE LAS DEPENDENCIAS", res.cleaned_text)

    def test_geo_zones(self):
        self.sanitizer.set_rule_enabled("geo_zones", True)
        text = "Hechos en CASTILLA-LA MANCHA y Cáceres; traslado a Andalucía desde Castilla y León."
        res = self.sanitizer.sanitize(text)
        for zona in ("CASTILLA-LA MANCHA", "Cáceres", "Andalucía", "Castilla y León"):
            self.assertNotIn(zona, res.cleaned_text)
        # La compuesta se sustituye entera, no deja "-LA MANCHA" ni "y León" sueltos
        self.assertNotIn("MANCHA", res.cleaned_text)
        self.assertNotIn("León", res.cleaned_text)
        self.assertEqual(res.matches_count["Zonas Geográficas (CCAA y Provincias)"], 4)

    def test_geo_zones_without_accents(self):
        self.sanitizer.set_rule_enabled("geo_zones", True)
        res = self.sanitizer.sanitize("Destino: ANDALUCIA, provincia de CACERES.")
        self.assertNotIn("ANDALUCIA", res.cleaned_text)
        self.assertNotIn("CACERES", res.cleaned_text)

    def test_geo_zones_custom_list_and_word_boundary(self):
        self.sanitizer.set_rule_enabled("geo_zones", True)
        self.sanitizer.set_geo_zones(["Cáceres"])
        res = self.sanitizer.sanitize("De Cáceres a Andalucía. Los andaluces y Cacereños.")
        self.assertNotIn("Cáceres", res.cleaned_text)
        self.assertIn("Andalucía", res.cleaned_text)
        self.assertIn("Cacereños", res.cleaned_text)

    def test_geo_zones_off_by_default(self):
        res = self.sanitizer.sanitize("Vive en Andalucía.")
        self.assertIn("Andalucía", res.cleaned_text)


if __name__ == "__main__":
    unittest.main()


