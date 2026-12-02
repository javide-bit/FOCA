import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from ocr_normalization import clean_ocr, detection_copy, is_spanish_word, looks_like_ocr_act, person_span


class TestOCRNormalization(unittest.TestCase):
    def test_discards_false_structure_and_keeps_real_text(self):
        text = (
            "# OP ae ee\n## 1U13. é Na\n# (Mey\n173\n| |\n"
            "# ACTA DE DECLARACIÓN.-\n"
            "### y que entiende correctamente el castellano.\n"
            "PREGUNTADA por su relación con Tomás MANIFIESTA que ese día habló con él.\n"
        )
        mapped = clean_ocr(text)
        self.assertEqual(mapped.text, (
            "# ACTA DE DECLARACIÓN.-\n"
            "y que entiende correctamente el castellano.\n"
            "PREGUNTADA por su relación con Tomás MANIFIESTA que ese día habló con él.\n"
        ))
        start = mapped.text.index("Tomás")
        self.assertEqual(mapped.original_span(start, start + 5), (text.index("Tomás"), text.index("Tomás") + 5))
        self.assertTrue(looks_like_ocr_act(text))
        self.assertFalse(looks_like_ocr_act("## Plan de formación\nPrimera sesión"))

    def test_wrap_projects_over_original_newline(self):
        text = "Comparece Tomás Iba-\r\n rra y lee el acta.\r\n"
        mapped = clean_ocr(text)
        self.assertEqual(mapped.text, "Comparece Tomás Ibarra y lee el acta.\r\n")
        start = mapped.text.index("Tomás")
        original_span = mapped.original_span(start, start + len("Tomás Ibarra"))
        self.assertEqual(text[slice(*original_span)], "Tomás Iba-\r\n rra")

    def test_preserves_meaningful_markdown_and_name_fragments(self):
        source = (
            "---\ntitle: Título\n---\n\n"
            "```text\npro-\npio\n|\n```\n\n"
            "| Día | Lugar |\n| --- | --- |\n| Uno | Otro |\n\n"
            "Tere\n"
        )
        self.assertEqual(clean_ocr(source).text, source)

    def test_normalizes_quotes_only_on_detection_copy(self):
        source = 'Comentó «MIRA NEREA, CHARO SE HA HECHO EL TRATAMIENTO». Luego habló.'
        mapped = detection_copy(source)
        expected = 'Comentó «Mira Nerea, Charo se ha hecho el tratamiento». Luego habló.'
        self.assertEqual(mapped.text, expected)
        start = expected.index("Charo")
        self.assertEqual(source[slice(*mapped.original_span(start, start + 5))], "CHARO")

    def test_person_spans_stop_at_verbs_and_keep_treatments(self):
        source = 'relación con D. Tomás MANIFIESTA que habló con él'
        span = person_span(source, source.index("D."), source.index(" que"))
        self.assertEqual(source[slice(*span)], "Tomás")
        for source in ("No obstante", "Otro día", "Secretario:", "JEFATURA SUPERIOR DE POLICÍA",
                       "circunstancias personales MANIFIESTA", "HECHO", "TRATAMIENTO", "óvulos"):
            with self.subTest(source=source):
                self.assertIsNone(person_span(source, 0, len(source)))
        name = "Celia, MANIFIESTA"
        self.assertEqual(person_span(name, 0, len(name), strong=True), (0, 5))
        name = "Toma\u0301s MANIFIESTA"
        self.assertEqual(person_span(name, 0, len(name), ("Tomás",)), (0, 6))
        quote = "CHARO SE HA HECHO EL TRATAMIENTO"
        self.assertEqual(person_span(quote, 0, len(quote)), (0, 5))
        quote = "MIRA NEREA"
        self.assertIsNone(person_span(quote, 0, len(quote)))

    def test_spell_check_protects_real_words_from_fuzzy_matches(self):
        self.assertTrue(is_spanish_word("AULA"))
        self.assertTrue(is_spanish_word("ovulos"))
        self.assertFalse(is_spanish_word("elia"))

    def test_spaced_heading_preserved_and_single_letters_rejected_as_person(self):
        source = "A D V E R T E N C I A S   L E G A L E S :\nTexto de la diligencia.\n"
        self.assertEqual(clean_ocr(source).text, source)
        for sample in ("R T", "N C", "L E S", "posee fotos de los daños"):
            with self.subTest(sample=sample):
                self.assertIsNone(person_span(sample, 0, len(sample), strong=True))


if __name__ == "__main__":
    unittest.main()
