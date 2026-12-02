import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from entity_registry import EntityRegistry, canonical_key


class EntityRegistryTests(unittest.TestCase):
    def test_variants_seed_nickname_and_original_offsets(self):
        registry = EntityRegistry()
        identity = registry.register("PERSONA", "Dña. Rosario Vidal")
        self.assertEqual(identity.key, "rosario vidal")
        text = "«MIRA CHARO VIDAL, Rosario y CHARO». Cruzó Rosarios."
        matches = list(registry.exact(text))
        self.assertEqual([text[m.start:m.end] for m in matches], ["CHARO VIDAL", "Rosario", "CHARO"])
        self.assertTrue(all(match.entity is identity for match in matches))
        self.assertEqual(identity.variants, {"Dña. Rosario Vidal"})
        registry.note_variant(identity, matches[0].surface)
        self.assertEqual(identity.variants, {"Dña. Rosario Vidal", "CHARO VIDAL"})

        accent = registry.register("PERSONA", "Tomás Ibarra")
        decomposed = "Dijo TOMA\u0301S\nIbarra, sin más."
        match = next(registry.exact(decomposed))
        self.assertIs(match.entity, accent)
        self.assertEqual(decomposed[match.start:match.end], "TOMA\u0301S\nIbarra")
        self.assertEqual(canonical_key("Dr. Íñigo Peña"), "iñigo peña")
        self.assertEqual(canonical_key("Ãlvaro Pena"), "alvaro pena")

    def test_same_given_name_distinct_families_ambiguous_short_form(self):
        registry = EntityRegistry()
        first = registry.register("PERSONA", "Rosario")
        self.assertIs(registry.register("PERSONA", "Rosario Vidal"), first)
        second = registry.register("PERSONA", "Rosario Mora")
        self.assertIsNot(first, second)
        matches = list(registry.exact("Rosario Vidal, Rosario Mora y CHARO."))
        self.assertEqual([match.surface for match in matches], ["Rosario Vidal", "Rosario Mora", "CHARO"])
        self.assertIs(matches[0].entity, first)
        self.assertIs(matches[1].entity, second)
        self.assertTrue(matches[2].entity.ambiguous)
        repeated = list(registry.exact("Charo."))[0]
        self.assertIs(repeated.entity, matches[2].entity)

    def test_organization_wins_over_contained_entities(self):
        registry = EntityRegistry()
        organization = registry.register("ORG", "Clínica Ramón Soria")
        self.assertIs(registry.register("ORG", "Grupo Ramón Soria"), organization)
        registry.register("PERSONA", "Ramón Soria")
        registry.register("ZONA", "Soria")
        text = "en la Clínica Ramón Soria"
        matches = list(registry.exact(text))
        self.assertEqual([(match.surface, match.entity) for match in matches], [("Clínica Ramón Soria", organization)])
        self.assertEqual(
            {match.entity.kind for match in registry.exact(text, overlapping=True)}, {"ORG", "PERSONA", "ZONA"}
        )

    def test_fuzzy_requires_unambiguous_name_and_context_and_lexical_check(self):
        registry = EntityRegistry()
        known = registry.register("PERSONA", "Celia Morán")
        registry.register("PERSONA", "Paula Ibarra")
        text = "es marido de elia, coordinadora.\nEs marido de aula, coordinadora.\n[PERSONA_4]"
        matches = list(registry.fuzzy(text, lambda word: word in {"aula", "es", "de"}))
        self.assertEqual(
            [(match.surface, match.reason) for match in matches],
            [("elia", "recuperado_en_barrido"), ("aula", "revisar_truncado")],
        )
        self.assertIs(matches[0].entity, known)

    def test_restore_keeps_stable_identity_and_placeholder(self):
        registry = EntityRegistry()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "entidades.json"
            path.write_text('{"PERSONA":["Tomás Ibarra"],"ORG":["Clínica Almendro"]}', encoding="utf-8")
            registry.load_seed(path)
            known = next(registry.exact("TOMÁS")).entity
            known.placeholder = "[PERSONA_42]"
            registry.save(path)
            restored = EntityRegistry.load(path)
            identity = next(restored.exact("Tomás Ibarra.")).entity
            self.assertEqual(identity.key, known.key)
            self.assertEqual(identity.placeholder, "[PERSONA_42]")
            self.assertEqual(identity.variants, {"Tomás Ibarra"})
            self.assertEqual(list(restored.exact("[PERSONA_42]")), [])

    def test_single_character_person_aliases_are_never_registered(self):
        registry = EntityRegistry()
        registry.register("PERSONA", "R T")
        registry.register("PERSONA", "J. Pérez")
        registry.register("PERSONA", "Al-nashid")
        text = "art. 433 de L.E.Crim., del R.D., al respecto y firma/n. Acudió J. Pérez."
        matches = [m.surface for m in registry.exact(text)]
        self.assertEqual(matches, ["J. Pérez"])


if __name__ == "__main__":
    unittest.main()
