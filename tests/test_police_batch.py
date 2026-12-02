"""Regresiones del lote de actas con datos exclusivamente sintéticos."""

import re
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sanitizer import MarkdownSanitizer


PERSON = re.compile(r"\[PERSONA_\d+\]")


def synthetic_ner(patterns):
    def recognize(text):
        matches = sorted((match for pattern in patterns for match in re.finditer(pattern, text)),
                         key=lambda item: item.start())
        return SimpleNamespace(ents=[SimpleNamespace(label_="PER", start_char=match.start(), end_char=match.end())
                                     for match in matches])

    return Mock(max_length=0, side_effect=recognize) if patterns else None


def cleaned(batch):
    return [result.cleaned_text for result in batch.results]


class TestPoliceBatch(unittest.TestCase):
    def setUp(self):
        self.engine = MarkdownSanitizer(mode="pseudonym")

    def run_batch(self, *documents, ner=(), **options):
        with patch("police_batch.cargar_ner", return_value=synthetic_ner(ner)):
            return self.engine.sanitize_batch(documents, police=True, **options)

    def test_t01_t02_t03_registry_shares_full_names_nicknames_and_filiation(self):
        batch = self.run_batch(
            "Rosario Vidal habló con Tomás Ibarra.",
            "Charo llegó con Rosario. Después se oyó decir CHARO.",
            "ROSARIO dijo que la persona acredita ser Tomás Ibarra.",
            ner=(r"\bRosario Vidal\b", r"\bTomás Ibarra\b"),
        )
        first, second, third = cleaned(batch)
        rosario, tomas = PERSON.findall(first)
        self.assertNotEqual(rosario, tomas)
        self.assertEqual(PERSON.findall(second), [rosario, rosario, rosario])
        self.assertEqual(third, f"{rosario} dijo que la persona acredita ser {tomas}.")
        people = {row["placeholder"]: row for row in batch.mapping if row["tipo"] == "PERSONA"}
        self.assertEqual(people[rosario]["documentos"], [1, 2, 3])
        self.assertEqual(people[rosario]["ocurrencias"], 5)
        self.assertEqual(people[tomas]["documentos"], [1, 3])
        self.assertEqual(people[tomas]["ocurrencias"], 2)

    def test_t04_t05_t06_t17_erroneous_ner_spans_preserve_acta_and_narrative(self):
        unmodified = (
            "No obstante, Otro día, Que la declarante volvió.\n"
            "PREGUNTADO por las circunstancias personales MANIFIESTA que puede declarar.\n"
            "Secretario:\nJEFATURA SUPERIOR DE POLICÍA\n"
            "el número de óvulos ya mencionado.\n"
            "SE ESTÁ HACIENDO UN TRATAMIENTO."
        )
        batch = self.run_batch(
            unmodified, "relación con Tomás MANIFIESTA que volvió.",
            ner=(r"\bNo\b", r"\bOtro\b", r"\bQue\b", r"\bSecretario\b", r"(?i)\bjefatura superior\b",
                 r"\bcircunstancias personales MANIFIESTA\b", r"\bTomás MANIFIESTA\b",
                 r"(?i)\btratamiento\b", r"\bóvulos\b"),
        )
        untouched, clipped = cleaned(batch)
        self.assertEqual(untouched, unmodified)
        self.assertEqual(clipped, "relación con [PERSONA_1] MANIFIESTA que volvió.")
        self.assertEqual(batch.mapping[0]["variantes"], ["Tomás"])

    def test_t07_literal_uppercase_quote_reuses_registry_and_preserves_verbs(self):
        introduction = "Acredita ser Nerea Quintana. Rosario Vidal estaba presente."
        quote = "“MIRA NEREA, CHARO SE HA HECHO EL TRATAMIENTO”"
        batch = self.run_batch(introduction, quote, ner=(r"\bRosario Vidal\b", r"(?i)\bhecho\b", r"(?i)\btratamiento\b"))
        first, second = cleaned(batch)
        nerea, rosario = PERSON.findall(first)
        self.assertNotEqual(nerea, rosario)
        self.assertEqual(second, f"“MIRA {nerea}, {rosario} SE HA HECHO EL TRATAMIENTO”")

    def test_t08_residual_recovers_repeated_undetected_given_names(self):
        self.engine.set_rule_enabled("names_caps", False)
        body = "Dijo que celia vendría. " * 24 + "CELIA regresó."
        batch = self.run_batch("La testigo Celia Morán habló.", body, ner=(r"\bCelia Morán\b",))
        first, second = cleaned(batch)
        placeholder = PERSON.search(first)[0]
        self.assertEqual(PERSON.findall(second), [placeholder] * 25)
        self.assertNotIn("celia", second.casefold())
        self.assertEqual(batch.recovered, 25)
        self.assertEqual(batch.mapping[0]["ocurrencias"], 26)
        self.assertIn("Coincidencias exactas residuales: 0", batch.report())

    def test_t09_t10_t11_fuzzy_recovery_and_common_word_review(self):
        plain = "se reunió en el aula de formación."
        self.assertEqual(cleaned(self.run_batch(plain)), [plain])
        with tempfile.TemporaryDirectory() as directory:
            seed = Path(directory) / "entidades_semilla.txt"
            seed.write_text("Celia Morán\nPaula Ibarra\n", encoding="utf-8")
            batch = self.run_batch(
                "es marido de elia, coordinadora.\nes marido de aula, coordinadora.", seed_path=seed,
            )
        self.assertEqual(cleaned(batch), ["es marido de [PERSONA_1], coordinadora.\nes marido de aula, coordinadora."])
        self.assertIn(("recuperado_en_barrido", 1), [(item.reason, item.line) for item in batch.reviews])
        review = next(item for item in batch.reviews if item.reason == "revisar_truncado" and item.line == 2)
        self.assertEqual(review.offset, len("es marido de elia, coordinadora.\nes marido de "))
        self.assertNotIn("aula", review.context.casefold())
        self.assertNotIn("elia", batch.report().casefold())

    def test_t12_organization_takes_precedence_over_a_person_and_a_zone(self):
        source = "en la clínica Ramón Soria y en la Clínica Almendro"
        ner = (r"\bRamón Soria\b",)
        self.assertEqual(cleaned(self.run_batch(source, ner=ner)), ["en la [ORG_1] y en la [ORG_2]"])
        self.assertEqual(cleaned(self.run_batch(source, ner=ner, orgs="conservar")), [source])

    def test_t13_t14_address_span_contains_all_ocr_components(self):
        first = "con domicilio en Calle del Olmo, n.2 11, 324, de Madrid, y teléfono 600 11 22 33"
        second = "con domicilio en Avenida del Sauce n.? 6 portal 3, 49B, de Madrid"
        self.assertEqual(cleaned(self.run_batch(first, second)), [
            "con domicilio en [DOMICILIO_1], de [ZONA_1], y teléfono [TELEFONO_1]",
            "con domicilio en [DOMICILIO_2], de [ZONA_1]",
        ])

    def test_t15_labels_and_procedure_number_policy(self):
        source = "Instructor: 123.456 Atestado: 11111/26 Secretario: 654.321 Dependencia: Madrid-San Blas"
        default = cleaned(self.run_batch(source))[0]
        self.assertIn("Instructor: [CARNE_1] Atestado: 11111/26 Secretario: [CARNE_2] Dependencia: ", default)
        configured = cleaned(self.run_batch(source, atestado=True))[0]
        self.assertIn("Instructor: [CARNE_1] Atestado: [ATESTADO_1] Secretario: [CARNE_2] Dependencia: ", configured)
        preserved = cleaned(self.run_batch(source, carnes=False))[0]
        self.assertIn("Instructor: 123.456 Atestado: 11111/26 Secretario: 654.321 Dependencia: ", preserved)

    def test_t16_removes_false_ocr_headings_and_keeps_real_text(self):
        source = "# OP ae ee\n## 1U13. é Na\n### y que entiende correctamente el castellano."
        self.assertEqual(cleaned(self.run_batch(source)), ["y que entiende correctamente el castellano."])

    def test_t18_full_record_has_no_residual_and_a_consistent_audit(self):
        paragraphs = [
            "PREGUNTADA por su participación en la reunión MANIFIESTA que llegó temprano y quedó a la espera. "
            "Durante la espera tomó notas sobre las preguntas. Explica que entregó una copia del documento "
            "y que pidió introducir una aclaración junto a la última respuesta."
            for _ in range(18)
        ]
        document = "\n\n".join([
            "# ACTA DE DECLARACIÓN.-\n# OP ae ee\nInstructor: 123.456\nAtestado: 11111/26\nSecretario: 654.321",
            "Acredita ser Rosario Vidal, con DNI 12345678-Z y con domicilio en Calle del Olmo, n.2 11, 324, "
            "de Madrid, y teléfono 600 11 22 33.",
            "Acredita ser Nerea Quintana. Refirió que habló con Tomás Ibarra y con Celia Morán.",
            "Relación con Tomás MANIFIESTA que la reunión transcurrió con normalidad.",
            "“MIRA NEREA, CHARO SE HA HECHO EL TRATAMIENTO”. El número de óvulos ya mencionado.",
            "Se reunió con Celia en la clínica Ramón Soria y en la Clínica Almendro.",
            "Después dijo que es marido de elia, coordinadora.",
            "### y que entiende correctamente el castellano.",
            *paragraphs,
            "En prueba de conformidad, lee el acta y afirma que no tiene nada más que decir. CERTIFICO.",
        ])
        ner = (r"\bTomás Ibarra\b", r"\bCelia Morán\b", r"\bTomás MANIFIESTA\b", r"(?i)\bhecho\b")
        batch = self.run_batch(document, ner=ner, atestado=True)
        output = cleaned(batch)[0]
        self.assertEqual(list(batch.registry.exact(output)), [])
        self.assertLess(batch.altered_token_rate, 0.005)
        self.assertGreater(batch.reference_tokens, 800)
        self.assertEqual(output.count(paragraphs[0]), 18)
        self.assertIn("SE HA HECHO EL TRATAMIENTO", output)
        self.assertIn("óvulos", output)
        self.assertNotIn("elia", output.casefold())
        self.assertGreaterEqual(batch.recovered, 1)
        self.assertEqual(len(batch.mapping), len({row["placeholder"] for row in batch.mapping}))
        for row in batch.mapping:
            with self.subTest(placeholder=row["placeholder"]):
                self.assertEqual(row["ocurrencias"], output.count(row["placeholder"]))
                self.assertEqual(row["documentos"], [1])
        report = batch.report()
        for private_text in ("Rosario", "Tomás", "Celia", "12345678", "Olmo", "Ramón"):
            self.assertNotIn(private_text, report)

    def test_batch_is_deterministic_for_same_inputs_and_config(self):
        samples = [
            ("Acredita ser Rosario Vidal. Habló con Charo.", "CHARO volvió."),
            ("Acredita ser Rosario Vidal.", "Acredita ser Rosario Mora.", "CHARO volvió."),
            ("Se reunió en la Clínica Almendro.", "Después volvió a Almendro."),
        ]
        for documents in samples:
            with self.subTest(documents=documents):
                first = self.run_batch(*documents)
                second = self.run_batch(*documents)
                self.assertEqual(cleaned(first), cleaned(second))
                self.assertEqual(first.mapping, second.mapping)
                self.assertEqual(first.report(), second.report())

    def test_frontmatter_and_narrative_denunciante_do_not_corrupt_acta(self):
        doc = (
            "---\n"
            'title: "A D V E R T E N C I A S   L E G A L E S"\n'
            "---\n"
            "Instructor: 152278 Atestado nº: 24879/26\n"
            "COMPARECE: acredita ser Mykhaylo DRAGANCHUK, con domicilio en Calle De Fraga, Nº 5, P01 A, de Madrid.\n"
            "MANIFIESTA: Que el denunciante posee fotos de los daños, adjuntándose a la presente.\n"
            "Que los hechos ocurrieron en Calle De Fraga, entre las 20:25 y 20:51.\n"
            "A D V E R T E N C I A S   L E G A L E S :\n"
            "art. 433 de L.E.Crim., del R.D. que lo desarrolla, firma/n el presente documento.\n"
            "El Policía con C.P 132.048 y Instructor: 132048.\n"
        )
        batch = self.run_batch(doc)
        out = cleaned(batch)[0]
        self.assertNotIn("title:", out)
        self.assertNotIn("Mykhaylo", out)
        self.assertNotIn("Fraga", out)
        self.assertNotIn("132.048", out)
        self.assertIn("Que el denunciante posee fotos de los daños", out)
        self.assertIn("art. 433 de L.E.Crim.", out)
        self.assertIn("del R.D. que lo desarrolla", out)
        self.assertIn("firma/n el presente documento", out)
        self.assertIn("A D V E R T E N C I A S   L E G A L E S :", out)
        self.assertEqual(batch.reviews, [])
        for row in batch.mapping:
            self.assertEqual(row["ocurrencias"], out.count(row["placeholder"]))


if __name__ == "__main__":
    unittest.main()
