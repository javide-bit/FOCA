import os
import re
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from sanitizer import MarkdownSanitizer


def _ner_stub(mentions):
    def recognize(text):
        entities = []
        offset = 0
        for name, label in mentions:
            start = text.index(name, offset)
            offset = start + len(name)
            entity = MagicMock(text=name, label_=label, start_char=start, end_char=offset)
            entity.__iter__.return_value = iter([SimpleNamespace(pos_="PROPN")])
            entities.append(entity)
        return SimpleNamespace(ents=entities)

    return Mock(max_length=0, side_effect=recognize)


class TestMarkdownSanitizer(unittest.TestCase):
    def setUp(self):
        self.sanitizer = MarkdownSanitizer(mode="replace")

    def test_frontmatter_is_protected_when_disabled(self):
        self.sanitizer.set_rule_enabled("yaml_frontmatter", False)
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

    def test_seudonimos_comparten_etiqueta_entre_formatos(self):
        san = MarkdownSanitizer(mode="pseudonym")
        text = ("Instructor: 631578, C.P. 631.578, Secretario: 824631. "
                "Actuación en CÁCERES y Cáceres. Traslado a CASTILLA-LA MANCHA y Castilla La Mancha.")
        res = san.sanitize(text)
        for first, second in (("631578", "631.578"), ("CÁCERES", "Cáceres"),
                              ("CASTILLA-LA MANCHA", "Castilla La Mancha")):
            tag = res.pseudonym_map[first]
            self.assertEqual(tag, res.pseudonym_map[second])
            self.assertEqual(res.cleaned_text.count(tag), 2)
        self.assertNotEqual(res.pseudonym_map["631578"], res.pseudonym_map["824631"])
        self.assertEqual(res.total_changes, 7)
        self.assertEqual(len(res.changes_log), 7)
        repeated = san.sanitize("Instructor: 631.578")
        self.assertEqual(repeated.pseudonym_map["631.578"], res.pseudonym_map["631578"])
        san.reset_pseudonyms()
        fresh = san.sanitize("Instructor: 824631")
        self.assertEqual(fresh.pseudonym_map, {"824631": "[REFERENCIA_1]"})

    def test_comparecencia_sin_modelo_ner(self):
        san = MarkdownSanitizer(mode="pseudonym")
        san.set_rule_enabled("names_ner", False)
        san.set_rule_enabled("names_caps", False)
        text = ("NÚMERO DE SOPORTE:\nT12345678, acredita ser Alba Del Río , país de nacionalidad. "
                "Referencia interna QT12345678Q")
        res = san.sanitize(text)
        self.assertEqual(res.cleaned_text,
                         "NÚMERO DE SOPORTE:\n[DNI_1], acredita ser [PERSONA_1] , país de nacionalidad. "
                         "Referencia interna QT12345678Q")
        self.assertEqual(res.total_changes, 2)

    def test_organismo_en_mayusculas_no_es_persona(self):
        res = self.sanitizer.sanitize("se remite al ARCHIVO DE LAS DEPENDENCIAS, conforme a lo previsto")
        self.assertIn("ARCHIVO DE LAS DEPENDENCIAS", res.cleaned_text)

    # --- Noticias: nombres en texto corrido (theobjetive.pdf) ---
    def test_nombres_en_texto_corrido(self):
        text = ("Luis Alvise Pérez en su último mitin en Móstoles. Según Lidia Ramirez, "
                "Alvise dona 50.000 euros a la asociación de Jordi Sabaté. Antonio Rodríguez es jefe de Redacción.")
        res = self.sanitizer.sanitize(text)
        for fuga in ("Alvise", "Pérez", "Lidia Ramirez", "Jordi Sabaté", "Antonio Rodríguez"):
            self.assertNotIn(fuga, res.cleaned_text)
        self.assertIn("Móstoles", res.cleaned_text)  # lugar: no es persona

    def test_marcas_y_sociedades_no_son_personas(self):
        san = MarkdownSanitizer(mode="pseudonym")
        res = san.sanitize("Patrocinado por Resistencia Popular SL. Conduce el Nissan ARIYA o el Nuevo Nissan LEAF.")
        self.assertEqual(res.pseudonym_map, {})
        self.assertIn("Nissan ARIYA", res.cleaned_text)
        # Misma marca escrita como nombre en otra frase: el NER la toma por persona, el veto la salva
        res = san.sanitize("El Nissan ARIYA es eléctrico. Lo dijo Nissan Ariya en su web, según Lidia Ramirez.")
        self.assertIn("Nissan Ariya", res.cleaned_text)
        self.assertNotIn("Lidia Ramirez", res.cleaned_text)

    def test_alias_y_variante_ocr_comparten_seudonimo_sin_ocultar_marcas(self):
        names = ("Luján", "Marina Luján Cruz", "MMarina‘Luján’ Cruz", "Sol Azul", "Amazon",
                 "Jorge Vara", "Quino", "Clara Martín", "Clara Bueno", "Clara Martín SL")
        text = ("Luján declaró. Marina Luján Cruz confirmó los hechos. MMarina‘Luján’ Cruz interviene. "
                "La marca Sol Azul vende el libro por Amazon. Jorge Vara, también conocido como Quino, habló. "
                "Clara Martín y Clara Bueno asistieron. La empresa Clara Martín SL fabrica el producto.")
        nlp = _ner_stub([(name, "PER") for name in names])
        san = MarkdownSanitizer(mode="pseudonym")
        with patch("sanitizer.cargar_ner", return_value=nlp):
            res = san.sanitize(text)

        mapping = res.pseudonym_map
        self.assertEqual(mapping["Luján"], mapping["Marina Luján Cruz"])
        self.assertEqual(mapping["MMarina‘Luján’ Cruz"], mapping["Marina Luján Cruz"])
        self.assertEqual(mapping["Jorge Vara"], mapping["Quino"])
        self.assertNotEqual(mapping["Clara Martín"], mapping["Clara Bueno"])
        self.assertIn("Sol Azul vende el libro por Amazon", res.cleaned_text)
        self.assertIn("La empresa Clara Martín SL fabrica el producto", res.cleaned_text)
        self.assertEqual(res.total_changes, 7)
        self.assertEqual(len(res.changes_log), 7)

    def test_firma_variantes_y_cargos_en_articulo(self):
        text = ("### DIARIO · CULTURA · 27/11/2026 · ANA CORTÉS (Cádiz)\n\n"
                "# Interior presenta el informe\n\n"
                "Abdellatif Bellouchi lo confirmó. Según Abdellatif Bellouchi, pasó ayer. "
                "Bellouchi llamó a los asistentes. Abtellatiff Bellouchi lo contó. "
                "Bellochi lo repitió a los vecinos, a quienes Bellochi saludó en Bellochi. "
                "El responsable de Información lo confirmó.\n\n"
                "### UNA VILLA DE LUJO DE 15.000 EUROS POR SEMANA")
        mentions = [("CORTÉS", "ORG"), ("Interior", "PER"), ("Abdellatif Bellouchi", "PER"),
                    ("Abdellatif Bellouchi", "PER"), ("Bellouchi", "PER"), ("Abtellatiff Bellouchi", "PER"),
                    ("Bellochi", "LOC"), ("Bellochi", "LOC"), ("Bellochi", "LOC"), ("Información", "PER")]
        san = MarkdownSanitizer(mode="pseudonym")
        with patch("sanitizer.cargar_ner", return_value=_ner_stub(mentions)):
            res = san.sanitize(text)

        tag = res.pseudonym_map["Abdellatif Bellouchi"]
        for variant in ("Bellouchi", "Abtellatiff Bellouchi", "Bellochi"):
            self.assertEqual(res.pseudonym_map[variant], tag)
        self.assertEqual(res.cleaned_text.count(tag), 6)
        self.assertIn("saludó en Bellochi", res.cleaned_text)
        self.assertNotIn("ANA CORTÉS", res.cleaned_text)
        self.assertIn("# Interior presenta el informe", res.cleaned_text)
        self.assertIn("responsable de Información", res.cleaned_text)
        self.assertIn("### UNA VILLA DE LUJO DE 15.000 EUROS POR SEMANA", res.cleaned_text)

    def test_referencias_de_recibo_y_tarjeta_truncada(self):
        text = "Payment number A1X23K90 Receipt number 123456-abcd Mastercard4217. Total: $21.20."
        sanitized = MarkdownSanitizer(mode="pseudonym").sanitize(text)
        self.assertRegex(sanitized.cleaned_text, r"Payment number \[REFERENCIA_\d+\] Receipt number \[REFERENCIA_\d+\]")
        self.assertIn("Mastercard[TARJETA_1]. Total: $21.20.", sanitized.cleaned_text)

    def test_rotulos_e_identificadores_de_captura(self):
        text = (r"# TIRANDO DEL HILO OSINT | Bot API | Get ID | Polling | C:\Users\demo\Downloads" "\n"
                "# España OSINTOMATI\n> TIRANDO DEL HILO\n# SEE YOU NEXT YEAR\n"
                "Chat: Demostración (-1234567890) / Bot objetivo: 123456789:PruebaAbc...\n"
                "[Perfil](https://www.linkedin.com/in/perfil-demo)\n"
                "![Captura](caso_assets/imagen.png) <img src='https://example.org/caso.png'> "
                "![Referencia][img]\n[img]: https://example.org/imagen.png")
        nlp = _ner_stub([(v, "PER") for v in ("TIRANDO DEL HILO OSINT", "Bot API", "Get ID", "Polling",
                                             "España OSINTOMATI", "TIRANDO DEL HILO", "SEE YOU NEXT YEAR")])
        with patch("sanitizer.cargar_ner", return_value=nlp):
            result = MarkdownSanitizer(mode="pseudonym").sanitize(text)
        for term in ("TIRANDO DEL HILO OSINT", "Bot API", "Get ID", "Polling", "Captura", "Referencia",
                     "España OSINTOMATI", "> TIRANDO DEL HILO", "SEE YOU NEXT YEAR"):
            self.assertIn(term, result.cleaned_text)
        for term in ("PERSONA_", "-1234567890", "PruebaAbc", "perfil-demo", "caso_assets", "example.org", "\\demo\\"):
            self.assertNotIn(term, result.cleaned_text)

    def test_nombre_en_rutas_y_marca_en_texto(self):
        text = ("El príncipe heredero [***Moulay*** Hassan,](https://ejemplo.org/wiki/Moulay_Hassan) habló. "
                "![Retrato](Moulay_Hassan_assets/img_p1.jpg) Monzo y Digital Services CMS.")
        model = _ner_stub([("Hassan", "PER"), ("Monzo", "PER"), ("Digital Services CMS", "PER")])
        with patch("sanitizer.cargar_ner", return_value=model):
            result = MarkdownSanitizer(mode="pseudonym").sanitize(text)
        self.assertNotIn("Moulay", result.cleaned_text)
        self.assertIn("Retrato Monzo y Digital Services CMS", result.cleaned_text)
        self.assertTrue(result.path_contains_name("Desktop__Moulay_Hassan.md"))
        self.assertFalse(result.path_contains_name("Digital_Services_CMS.md"))

    def test_nombre_regnal_y_alfabetos_en_texto_y_urls(self):
        text = ("# Mohamed VI\n\n**Mohamed VI** (en árabe: محمد السادس, en [lenguas bereberes:](https://ejemplo.org/lenguas) "
                "ⵎⵓⵃⵎⵎⴷ ⵡⵉⵙⵙ ⵚⴹⵉⵚ). [Ficha de Mohammed VI](https://ejemplo.org/mohammed-vi). "
                "Mohamed habló. Mohamed V fue otro rey. King Mohammed VI figura en otra referencia. "
                "[Fuente](https://ejemplo.org/20181212211) y (https://ejemplo.org/ 20040001724-2004-12-06/123456789). "
                "[Crónica](https://ejemplo.org/mohammed-vis-discurso) [Libro](https://ejemplo.org/?dq=Muhammad+VI).")
        san = MarkdownSanitizer(mode="pseudonym")
        with patch("sanitizer.cargar_ner", return_value=_ner_stub([("King Mohammed", "PER")])):
            res = san.sanitize(text)

        tag = res.pseudonym_map["Mohamed VI"]
        for spelling in ("Mohamed", "Mohammed VI", "محمد السادس", "ⵎⵓⵃⵎⵎⴷ ⵡⵉⵙⵙ ⵚⴹⵉⵚ"):
            self.assertEqual(res.pseudonym_map[spelling], tag)
            self.assertNotIn(spelling, res.cleaned_text)
        self.assertNotEqual(res.pseudonym_map["Mohamed V"], tag)
        self.assertIn(f"Ficha de {tag}.", res.cleaned_text)
        self.assertIn(f"King {tag} figura", res.cleaned_text)
        self.assertNotIn("mohammed-vi", res.cleaned_text)
        self.assertNotIn("Muhammad+VI", res.cleaned_text)
        self.assertIn("[Fuente](https://ejemplo.org/20181212211)", res.cleaned_text)
        self.assertIn("(https://ejemplo.org/ 20040001724-2004-12-06/123456789)", res.cleaned_text)
        self.assertFalse(any(c.rule_id in {"ssn_es", "dni_nie_cif"} for c in res.changes_log))

    def test_nombres_en_anclas_y_rotulos_no_personales(self):
        text = ("[George Bush](https://ejemplo.org/George_W._Bush) publicó un texto. "
                "Religión, Residencia, Consorte. Distinguida Orden.")
        mentions = [(name, "PER") for name in ("George Bush", "Religión", "Residencia", "Consorte", "Distinguida Orden")]
        san = MarkdownSanitizer(mode="pseudonym")
        with patch("sanitizer.cargar_ner", return_value=_ner_stub(mentions)):
            res = san.sanitize(text)
        self.assertEqual(res.cleaned_text, "[PERSONA_1] publicó un texto. Religión, Residencia, Consorte. Distinguida Orden.")
        self.assertEqual(res.total_changes, 2)

    def test_nombre_en_una_negrita_parcial(self):
        text = "***Lalla*** Khadiya habló con Lalla Khadija."
        mentions = [("Lalla    Khadiya", "PER"), ("Lalla Khadija", "PER")]
        san = MarkdownSanitizer(mode="pseudonym")
        with patch("sanitizer.cargar_ner", return_value=_ner_stub(mentions)):
            res = san.sanitize(text)
        self.assertEqual(res.cleaned_text, "[PERSONA_1] habló con [PERSONA_1].")

    def test_nombre_en_ancla_antes_de_preposicion_y_autor_en_bibliografia(self):
        text = ("[Félix Houphouët-Boigny](https://ejemplo.org/Félix_Houphouët-Boigny) de Costa de Marfil.\n"
                "12. López, Mario (7 de junio de 2022). Texto de referencia.")
        mention = "Félix Houphouët-Boigny"
        san = MarkdownSanitizer(mode="pseudonym")

        def model(view):
            match = re.search(r"Félix Houphouët-Boigny[ \t]+de", view)
            return _ner_stub([(match[0], "PER")])(view)

        with patch("sanitizer.cargar_ner", return_value=Mock(max_length=0, side_effect=model)):
            res = san.sanitize(text)
        self.assertEqual(res.pseudonym_map[mention], "[PERSONA_1]")
        self.assertEqual(res.pseudonym_map["López, Mario"], "[PERSONA_2]")
        self.assertTrue(res.cleaned_text.startswith("[PERSONA_1] de Costa de Marfil."))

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

    def test_all_rules_enabled_by_default(self):
        self.assertTrue(all(rule.enabled for rule in self.sanitizer.rules.values()))
        res = self.sanitizer.sanitize("---\ntitle: Título\n---\n<!-- nota -->\nVive en Andalucía.")
        self.assertNotIn("title:", res.cleaned_text)
        self.assertNotIn("<!--", res.cleaned_text)
        self.assertNotIn("Andalucía", res.cleaned_text)

    def test_geo_zones_off_when_disabled(self):
        self.sanitizer.set_rule_enabled("geo_zones", False)
        res = self.sanitizer.sanitize("Vive en Andalucía.")
        self.assertIn("Andalucía", res.cleaned_text)

    def test_wrapped_urls_prevent_false_dni_ssn_and_preserve_closing_guillemet(self):
        san = MarkdownSanitizer(mode="pseudonym")
        text = (
            "1. «Nota» (https://web.archive.org/web/20181212211\n"
            "546/https://www.bbc.co.uk/news/world-afric\n"
            "a-13964550).\n"
            "2. «Artículo» (https://ejemplo.org/abci-3\n"
            "02746461523-20190712_galeria.html).\n"
            "3. «Decreto» (http://ejemplo.org/su-majestad-mohamed-vi-dn\n"
            "20040001724-2004-12-06/123456789-0abc).\n"
            "Mohamed VI habló.\n"
            "Obtenido de «https://es.wikipedia.org/w/index.php?title=Mohamed_VI_de_Marruecos&oldid=176»"
        )
        res = san.sanitize(text)
        self.assertFalse(any(c.rule_id in {"dni_nie_cif", "ssn_es"} for c in res.changes_log))
        self.assertIn("Obtenido de «[ENLACE_ELIMINADO]»", res.cleaned_text)
        self.assertNotIn("su-majestad-mohamed-vi", res.cleaned_text)

    def test_heading_boundary_email_ocr_and_personal_handle(self):
        san = MarkdownSanitizer(mode="pseudonym")
        text = (
            "Alvise dona fondos a la asociación de Jordi Sabaté\n\n"
            "## Antonio Rodríguez\n\n"
            "Lidia Ramírez\n\n"
            "## ‘Antonio Rodríguez\n\n"
            "Antonio Rodríguez (Madrid, 1976) es jefe de Redacción. e GantonioRG9\n\n"
            "ar@theobjectivecom"
        )
        res = san.sanitize(text)
        self.assertNotIn("Antonio Rodríguez", res.cleaned_text)
        self.assertNotIn("GantonioRG9", res.cleaned_text)
        self.assertNotIn("ar@theobjectivecom", res.cleaned_text)
        self.assertIn("[EMAIL_1]", res.cleaned_text)
        self.assertIn("[USUARIO_1]", res.cleaned_text)
        self.assertEqual(res.cleaned_text.count(res.pseudonym_map["Antonio Rodríguez"]), 3)
        self.assertEqual(res.cleaned_text.count(res.pseudonym_map["Jordi Sabaté"]), 1)

    def test_sentence_split_caps_heading_nonperson_words_and_sensitive_links(self):
        san = MarkdownSanitizer(mode="pseudonym")
        text = (
            "UNA VILLA DE LUJO DE 150.000 EUROS POR SEMANA\n"
            "Operativo para Abdellatif Hammouchi. Fuentes policiales denuncian los hechos.\n"
            "Abdellatif Hammouchi llegó con Bouchaib\n"
            "Lahlali y Amine Erras. Abtellatiff Hammouchi y Hammochi viajaron; Hammochi regresó.\n"
            "Fuentes policiales aseguran que no hubo comentarios.\n\n"
            "## Fortuna personal\n"
            "Caballero de la Real y Distinguida Orden de Carlos III.\n"
            "Ostenta el cargo de Amir al-Mu'minin. Especialmente tras el Hirak.\n"
            "Viajó a [Melilla](https://es.wikipedia.org/wiki/Melilla) y vio a "
            "[Recep Erdoğan](https://es.wikipedia.org/wiki/Recep_Tayyip_Erdo%C4%9Fan).\n"
            "6. West, Thomas; Alianak, Sonia (11 de mayo de 2022).\n"
            "[40.](https://es.wikipedia.org/wiki/Ignacio_Cembrero) "
            "[Cembrero, Ignacio (6 de septiembre de](https://es.wikipedia.org/wiki/Ignacio_Cembrero) 2009). ***Le Monde***.\n"
            "«Marokko - König im Besitz einer der schönsten Segelyachten der Welt»."
        )
        res = san.sanitize(text)
        self.assertIn("UNA VILLA DE LUJO DE 150.000 EUROS POR SEMANA", res.cleaned_text)
        self.assertIn("Fuentes policiales denuncian", res.cleaned_text)
        self.assertIn("Fuentes policiales aseguran", res.cleaned_text)
        self.assertIn("## Fortuna personal", res.cleaned_text)
        self.assertIn("Orden de Carlos III", res.cleaned_text)
        self.assertIn("Amir al-Mu'minin", res.cleaned_text)
        self.assertIn("tras el Hirak", res.cleaned_text)
        self.assertIn("Le Monde", res.cleaned_text)
        self.assertIn("Segelyachten", res.cleaned_text)
        for leak in ("Hammouchi", "Hammochi", "Bouchaib", "Lahlali", "West, Thomas", "Alianak, Sonia",
                     "Recep_Tayyip", "Ignacio_Cembrero", "wiki/Melilla", "[[ZONA", "[[PERSONA"):
            self.assertNotIn(leak, res.cleaned_text)
        tag = res.pseudonym_map["Abdellatif Hammouchi"]
        self.assertEqual(res.pseudonym_map["Abtellatiff Hammouchi"], tag)
        self.assertEqual(res.pseudonym_map["Hammochi"], tag)


if __name__ == "__main__":
    unittest.main()


