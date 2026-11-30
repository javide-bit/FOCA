import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


MAIN = Path(__file__).resolve().parents[1] / "src" / "main.py"
sys.path.insert(0, str(MAIN.parent))
import file_handlers


class TestActasCLI(unittest.TestCase):
    def run_foca(self, *args):
        return subprocess.run([sys.executable, MAIN, *args], capture_output=True, text=True, encoding="utf-8")

    def test_seed_mapping_report_and_persistent_registry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original = root / "acta.md"
            original.write_text("Rosario y CHARO. Es marido de aula, coordinadora.\n", encoding="utf-8")
            seed = root / "semilla.json"
            seed.write_text(json.dumps({"PERSONA": ["Rosario Vidal", "Paula Estrada"]}), encoding="utf-8")
            output, private = root / "salida", root / "privado"
            registry = private / "expediente.json"
            result = self.run_foca(original, "--semilla", seed, "-o", output,
                                   "--mapping-dir", private, "--registro", registry)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("[PERSONA_1] y [PERSONA_1]", (output / "acta.anon.md").read_text(encoding="utf-8"))
            self.assertIn("Rosario y CHARO", original.read_text(encoding="utf-8"))
            mapping = json.loads((private / "mapping.json").read_text(encoding="utf-8"))
            self.assertEqual(mapping[0]["ocurrencias"], 2)
            self.assertEqual(mapping[0]["variantes"], ["CHARO", "Rosario"])
            self.assertTrue(registry.is_file())
            self.assertFalse((output / "mapping.json").exists())
            report = (output / "informe.md").read_text(encoding="utf-8")
            self.assertIn("revisar_truncado", report)
            self.assertNotIn("aula", report)
            self.assertNotIn("Rosario", report)

            original.write_text("Nerea Quintana vio a Rosario Vidal.", encoding="utf-8")
            result = self.run_foca(original, "--registro", registry, "-o", output, "--mapping-dir", private)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("[PERSONA_2] vio a [PERSONA_1]", (output / "acta.anon.md").read_text(encoding="utf-8"))

    def test_residual_cancels_the_entire_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first, second = root / "a.md", root / "b.md"
            first.write_text("Consta la entrega de información.", encoding="utf-8")
            second.write_text("Rosario Vidal comparece.", encoding="utf-8")
            seed = root / "semilla.txt"
            seed.write_text("Rosario Vidal\n", encoding="utf-8")
            output = root / "salida"
            result = self.run_foca(first, second, "--semilla", seed, "-o", output,
                                   "--mapping-dir", root / "privado", "--mask", "ROSARIO")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertEqual(list(output.iterdir()), [])
            self.assertFalse((root / "privado").exists())

    def test_mapping_cannot_be_written_under_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original = root / "acta.md"
            original.write_text("Acta de declaración. Rosario Vidal comparece.", encoding="utf-8")
            output = root / "salida"
            result = self.run_foca(original, "-o", output, "--mapping-dir", output / "privado")
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertEqual(list(output.iterdir()), [])

    def test_private_paths_distinguish_extraction_directory_from_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            private = root / "privado"
            repository = root / "proyecto"
            repository.mkdir()
            (repository / ".git").touch()
            with patch.object(file_handlers, "__file__", str(root / "_MEI12345" / "file_handlers.py")):
                self.assertEqual(file_handlers.validate_private_path(private, [root / "salida"]), private)
                with self.assertRaisesRegex(ValueError, "repositorio Git"):
                    file_handlers.validate_private_path(repository / "privado", [root / "salida"])

    def test_existing_rules_keep_whole_sensitive_fields_and_certificate_hides_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original = root / "acta Rosario Vidal.md"
            original.write_text("Acta de declaración. Rosario Vidal, nacida en Madrid el 01/01/1980. "
                                "Su correo es Rosario.Vidal@example.test.", encoding="utf-8")
            output, private = root / "salida", root / "privado"
            result = self.run_foca(original, "-o", output, "--mapping-dir", private, "--audit")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            copy, = output.glob("documento_*.anon.md")
            text = copy.read_text(encoding="utf-8")
            self.assertIn("nacida en [NACIMIENTO_1]", text)
            self.assertIn("correo es [EMAIL_1]", text)
            self.assertNotIn("01/01/1980", text)
            self.assertNotIn("example.test", text)
            cert, = output.glob("certificado_auditoria_foca_*.md")
            self.assertNotIn("Rosario", cert.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
