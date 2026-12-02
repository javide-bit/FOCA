"""Pruebas de los detectores de actas con datos sintéticos."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from police_rules import detect_police_spans, organization_identity


def anonymize(text, **options):
    spans = detect_police_spans(text, **options)
    counters = {}
    placeholders = {}
    pieces = []
    previous_end = 0
    for span in spans:
        if not span.replace:
            continue
        key = (span.category, span.identity)
        if key not in placeholders:
            counters[span.category] = counters.get(span.category, 0) + 1
            placeholders[key] = f"[{span.category}_{counters[span.category]}]"
        pieces.extend((text[previous_end:span.start], placeholders[key]))
        previous_end = span.end
    return "".join(pieces) + text[previous_end:]


class TestPoliceRules(unittest.TestCase):
    def test_organizaciones_completas(self):
        text = "en la clínica Ramón Soria y en la Clínica Almendro"
        self.assertEqual(anonymize(text), "en la [ORG_1] y en la [ORG_2]")
        kept = detect_police_spans(text, orgs="conservar")
        self.assertEqual([(text[s.start:s.end], s.replace) for s in kept],
                         [("clínica Ramón Soria", False), ("Clínica Almendro", False)])

    def test_organizaciones_con_variantes(self):
        text = "Clínica Olivar Dorado y Grupo Olivar Dorado. Hospital La Paz. Laboratorio Nuevo Delirio."
        self.assertEqual(anonymize(text), "[ORG_1] y [ORG_1]. [ORG_2]. [ORG_3].")
        self.assertEqual(organization_identity("HOSPITAL LA PAZ"), organization_identity("La Paz"))

    def test_organismo_institucional_se_conserva(self):
        text = "Grupo de Policía Judicial"
        self.assertEqual(anonymize(text), text)

    def test_domicilio_con_componentes_ocr_y_municipio_independiente(self):
        text = "con domicilio en Calle del Olmo, n.2 11, 324, de Madrid, y teléfono 600 11 22 33"
        self.assertEqual(anonymize(text),
                         "con domicilio en [DOMICILIO_1], de [ZONA_1], y teléfono [TELEFONO_1]")
        self.assertEqual(anonymize(text, geo=False),
                         "con domicilio en [DOMICILIO_1], de Madrid, y teléfono [TELEFONO_1]")

    def test_domicilio_con_portal_y_piso(self):
        text = "con domicilio en Avenida del Sauce n.? 6 portal 3, 49B, de Villaflor."
        self.assertEqual(anonymize(text), "con domicilio en [DOMICILIO_1], de [ZONA_1].")

    def test_domicilio_multilinea_y_fin_de_oracion(self):
        text = "Domiciliada en Avda. De\nla Flor, n.º 5, Piso 2.º, B. Declaró ayer."
        self.assertEqual(anonymize(text), "Domiciliada en [DOMICILIO_1]. Declaró ayer.")
        text = "Vive en Calle de la Fuente 17. Declaró ayer."
        self.assertEqual(anonymize(text), "Vive en [DOMICILIO_1]. Declaró ayer.")

    def test_vive_en_lugar_sin_direccion(self):
        text = "Vive en el pueblo desde hace tiempo."
        self.assertEqual(anonymize(text), text)

    def test_via_numerada_fuera_de_la_filiacion(self):
        text = "Empezó en Calle del Sauce n.º 6 portal 3, 4.º B, donde hablaron. Volvió por la calle."
        self.assertEqual(anonymize(text), "Empezó en [DOMICILIO_1], donde hablaron. Volvió por la calle.")

    def test_carne_y_atestado_conservan_rotulos(self):
        text = "Instructor: 123.456 Atestado: 11111/26 Secretario: 654.321 Dependencia: Madrid-San Blas"
        self.assertEqual(anonymize(text, atestado=True),
                         "Instructor: [CARNE_1] Atestado: [ATESTADO_1] Secretario: [CARNE_2] Dependencia: Madrid-San Blas")
        self.assertEqual(anonymize(text),
                         "Instructor: [CARNE_1] Atestado: 11111/26 Secretario: [CARNE_2] Dependencia: Madrid-San Blas")
        reference = next(s for s in detect_police_spans(text) if s.category == "ATESTADO")
        self.assertFalse(reference.replace)

    def test_identificadores_con_ocr_y_formatos_equivalentes(self):
        text = ("Instructor: 12O.45l, C.P. 120451. Atestado n.º: 1O 234/2l. "
                "Teléfono: +34-6OO-11-22-33. Móvil: 600 11 22 33.")
        self.assertEqual(anonymize(text, atestado=True),
                         "Instructor: [CARNE_1], C.P. [CARNE_1]. Atestado n.º: [ATESTADO_1]. "
                         "Teléfono: [TELEFONO_1]. Móvil: [TELEFONO_1].")

    def test_dni_con_y_sin_letra_respetando_la_conjuncion(self):
        text = "D.N.I. 12 345 678 y teléfono 600112233. DNI 12345678-Z. NIE X-1234567-A."
        self.assertEqual(anonymize(text),
                         "D.N.I. [DNI_1] y teléfono [TELEFONO_1]. DNI [DNI_1]. NIE [DNI_2].")

    def test_cp_sin_punto_final_y_domicilio_con_piso_p01_y_calle_suelta(self):
        text = (
            "con domicilio en Calle De\nOlmo, Nº 5, P01 A, de Madrid. "
            "Hechos en Calle De Olmo, Número 5, Piso\nP01 A, de Madrid. "
            "Denuncia lo ocurrido en Calle De Olmo, entre las 20:00 y 21:00. "
            "Policía con C.P 132.048 y C.P. 152.278. Instructor: 132048."
        )
        out = anonymize(text)
        self.assertEqual(out.count("[DOMICILIO_1]"), 3)
        self.assertNotIn("Olmo", out)
        self.assertNotIn("P01", out)
        self.assertIn("C.P [CARNE_1] y C.P. [CARNE_2]. Instructor: [CARNE_1].", out)


if __name__ == "__main__":
    unittest.main()
