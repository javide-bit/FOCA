"""
sanitizer.py - Motor robusto de sanitización y anonimización de texto en Markdown sin conexión.
Especializado en protección de documentos oficiales, electorales, policiales y notas privadas.
Soporta sustitución por etiquetas, borrado y seudonimización consistente (PERSONA_1, PERSONA_2...).
"""

APP_VERSION = "2.1"  # versión única de FOCA (GUI, CLI, certificado y build)

import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Pattern, Tuple, Optional, Callable, Any


# Palabras clave y entidades institucionales que NUNCA deben borrarse como nombres de personas
EXCLUDED_OFFICIAL_KEYWORDS = {
    "MINISTERIO", "DIRECCION", "DIRECCIÓN", "POLICIA", "POLICÍA", "GUARDIA CIVIL",
    "TRIBUNAL", "JUZGADO", "COMISARIA", "COMISARÍA", "DELEGACION", "DELEGACIÓN",
    "SUBDELEGACION", "SUBDELEGACIÓN", "SECRETARIA", "SECRETARÍA", "BRIGADA",
    "PLANTILLA", "UNIDAD", "SECTOR", "DISTRITO", "AYUNTAMIENTO", "GOBIERNO",
    "ESTADO", "CONGRESO", "SENADO", "OFICIO", "ATESTADO", "DILIGENCIA",
    "ARCHIVO", "DEPENDENCIA", "INSPECTOR", "AGENTE", "SECRETARIO", "INSTRUCTOR", "PROVINCIA", "MUNICIPIO",
    "LOCALIDAD", "FECHA", "HORA", "PAGINA", "PÁGINA", "IMAGEN", "DOCUMENTO",
    "RELACION", "RELACIÓN", "FILIACION", "FILIACIÓN", "PERSONAS IMPLICADAS",
    "INTERVENCION", "INTERVENCIÓN", "HECHOS POLICIALES", "CLASE DE ACTUACION",
    "CLASE DE ACTUACIÓN", "NATURALEZA DE LUGAR", "ORIGEN DE LA ACTUACION",
    "ORIGEN DE LA ACTUACIÓN", "COLABORA OTRO CUERPO", "OTROS HECHOS",
    "JUNTA ELECTORAL", "MESA ELECTORAL", "COLEGIO ELECTORAL", "PARTIDO POLITICO",
    "PARTIDO POLÍTICO", "SUPERIORIDAD", "REPRESENTANTE", "ADMINISTRACION",
    "ADMINISTRACIÓN", "INSTRUCCION", "INSTRUCCIÓN", "DESCRIPCION", "DESCRIPCIÓN",
}


# Comunidades autónomas, ciudades autónomas y provincias de España (con variantes oficiales y castellanas).
# Lista por defecto de la regla 'geo_zones'; el usuario puede editarla desde la GUI.
GEO_ZONES = [
    # Comunidades y ciudades autónomas
    "Andalucía", "Aragón", "Principado de Asturias", "Asturias", "Illes Balears", "Islas Baleares",
    "Baleares", "Islas Canarias", "Canarias", "Cantabria", "Castilla y León", "Castilla-La Mancha",
    "Cataluña", "Catalunya", "Comunidad Valenciana", "Comunitat Valenciana", "Extremadura", "Galicia",
    "Comunidad de Madrid", "Región de Murcia", "Comunidad Foral de Navarra", "Navarra", "País Vasco",
    "Euskadi", "La Rioja", "Ceuta", "Melilla",
    # Provincias
    "Álava", "Araba", "Albacete", "Alicante", "Alacant", "Almería", "Ávila", "Badajoz", "Barcelona",
    "Burgos", "Cáceres", "Cádiz", "Castellón", "Castelló", "Ciudad Real", "Córdoba", "A Coruña",
    "La Coruña", "Cuenca", "Girona", "Gerona", "Granada", "Guadalajara", "Gipuzkoa", "Guipúzcoa",
    "Huelva", "Huesca", "Jaén", "León", "Lleida", "Lérida", "Lugo", "Madrid", "Málaga", "Murcia",
    "Ourense", "Orense", "Palencia", "Las Palmas", "Pontevedra", "Salamanca", "Santa Cruz de Tenerife",
    "Segovia", "Sevilla", "Soria", "Tarragona", "Teruel", "Toledo", "Valencia", "València",
    "Valladolid", "Bizkaia", "Vizcaya", "Zamora", "Zaragoza",
]

_ACCENT_CLASSES = {
    "a": "[aáà]", "e": "[eéè]", "i": "[iíï]", "o": "[oóò]", "u": "[uúü]",
    "á": "[aáà]", "à": "[aáà]", "é": "[eéè]", "è": "[eéè]", "í": "[iíï]", "ï": "[iíï]",
    "ó": "[oóò]", "ò": "[oóò]", "ú": "[uúü]", "ü": "[uúü]",
}


def build_geo_pattern(zones: List[str]) -> Optional[Pattern]:
    """Regex única para las zonas: insensible a mayúsculas y tildes, y con espacios/guiones intercambiables.
    Ordena de más larga a más corta para que 'Castilla y León' gane a 'León'."""
    alts = []
    for zone in sorted({z.strip() for z in zones if z.strip()}, key=len, reverse=True):
        words = re.split(r"[\s-]+", zone)
        parts = ["".join(_ACCENT_CLASSES.get(ch.lower(), re.escape(ch)) for ch in w) for w in words]
        alts.append(r"[\s-]+".join(parts))
    if not alts:
        return None
    return re.compile(r"\b(?:" + "|".join(alts) + r")\b", re.IGNORECASE)


@dataclass
class SanitizeRule:
    id: str
    name: str
    description: str
    default_replacement: str
    enabled: bool = True
    category: str = "General"


@dataclass
class ChangeLogItem:
    rule_id: str
    rule_name: str
    original: str
    replacement: str


@dataclass
class SanitizeResult:
    original_text: str
    cleaned_text: str
    matches_count: Dict[str, int] = field(default_factory=dict)
    total_changes: int = 0
    changes_log: List[ChangeLogItem] = field(default_factory=list)
    pseudonym_map: Dict[str, str] = field(default_factory=dict)


class MarkdownSanitizer:
    RULE_ORDER = [
        "yaml_frontmatter",
        "html_comments",
        "dni_nie_cif",
        "iban",
        "ssn_es",
        "license_plate",
        "ref_numbers",
        "filiation_names",
        "parents_names",
        "addresses",
        "birth_details",
        "geo_zones",
        "names_caps",
        "email",
        "phone",
        "ip_address",
        "credit_card",
        "api_key_token",
    ]

    PRESETS = {
        "recommended": [
            "dni_nie_cif", "iban", "ssn_es", "license_plate", "ref_numbers", "filiation_names",
            "parents_names", "addresses", "birth_details", "names_caps",
            "email", "phone", "ip_address", "api_key_token"
        ],
        "maximum": [
            "yaml_frontmatter", "html_comments", "dni_nie_cif", "iban", "ssn_es",
            "license_plate", "ref_numbers", "filiation_names", "parents_names", "addresses",
            "birth_details", "geo_zones", "names_caps", "email", "phone", "ip_address",
            "credit_card", "api_key_token"
        ],
        "basic": [
            "dni_nie_cif", "email", "phone"
        ],
        "electoral_police": [
            "dni_nie_cif", "iban", "ssn_es", "license_plate", "ref_numbers", "filiation_names",
            "parents_names", "addresses", "birth_details", "geo_zones", "names_caps",
            "phone", "email"
        ]
    }

    def __init__(self, mode: str = "replace", mask_tag: Optional[str] = None, consistent_pseudonyms: bool = False):
        """
        :param mode: 'replace' (sustituir por etiqueta), 'delete' (borrado), o 'pseudonym' (seudonimización coherente)
        :param mask_tag: Texto a usar si se elige un reemplazo uniforme (ej: '[REDACTADO]').
        :param consistent_pseudonyms: Si es True, asigna identificadores consistentes (PERSONA_1, etc.)
        """
        self.mode = mode
        self.mask_tag = mask_tag
        self.consistent_pseudonyms = consistent_pseudonyms or (mode == "pseudonym")
        self.rules: Dict[str, SanitizeRule] = self._build_default_rules()
        self.custom_words: List[str] = []
        self.custom_regex: List[Pattern] = []
        self.geo_pattern: Optional[Pattern] = build_geo_pattern(GEO_ZONES)

        # Estado para seudonimización consistente
        self.pseudonym_map: Dict[str, str] = {}
        self.pseudonym_counters: Dict[str, int] = {}

    def _build_default_rules(self) -> Dict[str, SanitizeRule]:
        return {
            "dni_nie_cif": SanitizeRule(
                id="dni_nie_cif",
                name="Documentos de Identidad (DNI/NIE/CIF)",
                description="Detecta DNI/NIE con o sin guiones, puntos y espacios (ej. 12345678-Z, 12345678Z, X-1234567-T)",
                default_replacement="[DNI_ELIMINADO]",
                enabled=True,
                category="Identificación",
            ),
            "iban": SanitizeRule(
                id="iban",
                name="Cuentas Bancarias (IBAN)",
                description="Detecta códigos de cuenta IBAN españoles y europeos (ej. ES12 3456 7890 12 3456789012)",
                default_replacement="[IBAN_ELIMINADO]",
                enabled=True,
                category="Financiero",
            ),
            "ssn_es": SanitizeRule(
                id="ssn_es",
                name="Seguridad Social (NUSS / NAF)",
                description="Detecta números de afiliación a la Seguridad Social (ej. 28 12345678 40)",
                default_replacement="[SSN_ELIMINADO]",
                enabled=True,
                category="Oficial",
            ),
            "license_plate": SanitizeRule(
                id="license_plate",
                name="Matrículas de Vehículos",
                description="Detecta matrículas españolas modernas (1234 BCD) y antiguas (M-1234-AB)",
                default_replacement="[MATRICULA_ELIMINADA]",
                enabled=True,
                category="Vehículos",
            ),
            "ref_numbers": SanitizeRule(
                id="ref_numbers",
                name="Números de Agente (C.P./TIP) y Pólizas",
                description="Detecta el número tras 'C.P.', 'TIP', 'carné profesional', 'Instructor:', 'Secretario:' o 'póliza' (conserva la etiqueta y el nº de atestado)",
                default_replacement="[REFERENCIA_ELIMINADA]",
                enabled=True,
                category="Oficial",
            ),
            "filiation_names": SanitizeRule(
                id="filiation_names",
                name="Nombres en Filiaciones / Identificaciones",
                description="Detecta nombres tras 'Identificado en vía pública', 'Denunciante', 'Filiado', 'el que... con DNI'",
                default_replacement="[NOMBRE_ELIMINADO]",
                enabled=True,
                category="Personal",
            ),
            "parents_names": SanitizeRule(
                id="parents_names",
                name="Nombres de Padres / Filiación Familiar",
                description="Detecta fórmulas 'hijo de PEDRO Y MARIA' o 'hijo de Juan y Laura'",
                default_replacement="[PADRES_ELIMINADOS]",
                enabled=True,
                category="Personal",
            ),
            "addresses": SanitizeRule(
                id="addresses",
                name="Domicilios y Direcciones Privadas",
                description="Detecta fórmulas 'con domicilio en CALLE... / AVENIDA...'",
                default_replacement="[DOMICILIO_ELIMINADO]",
                enabled=True,
                category="Personal",
            ),
            "birth_details": SanitizeRule(
                id="birth_details",
                name="Fechas y Lugares de Nacimiento",
                description="Detecta fórmulas 'nacido en CIUDAD el DD/MM/AAAA'",
                default_replacement="[DATOS_NACIMIENTO_ELIMINADOS]",
                enabled=True,
                category="Personal",
            ),
            "geo_zones": SanitizeRule(
                id="geo_zones",
                name="Zonas Geográficas (CCAA y Provincias)",
                description="Detecta comunidades autónomas y provincias de la lista editable (ej. Andalucía, Cáceres, CASTILLA-LA MANCHA)",
                default_replacement="[ZONA_ELIMINADA]",
                enabled=False,
                category="Personal",
            ),
            "names_caps": SanitizeRule(
                id="names_caps",
                name="Nombres de Personas (Formato 'Nombre APELLIDOS' o MAYÚSCULAS)",
                description="Detecta nombres tipo 'Ana Maria LOPEZ RUIZ' o 'LAURA GOMEZ PEREZ'",
                default_replacement="[NOMBRE_ELIMINADO]",
                enabled=True,
                category="Personal",
            ),
            "phone": SanitizeRule(
                id="phone",
                name="Números de Teléfono",
                description="Detecta números móviles y fijos (+34, 6xx, 7xx, 8xx, 9xx), protegiendo metadatos y fechas",
                default_replacement="[TELEFONO_ELIMINADO]",
                enabled=True,
                category="Contacto",
            ),
            "email": SanitizeRule(
                id="email",
                name="Correos Electrónicos (Emails)",
                description="Detecta direcciones de email estándar",
                default_replacement="[EMAIL_ELIMINADO]",
                enabled=True,
                category="Contacto",
            ),
            "ip_address": SanitizeRule(
                id="ip_address",
                name="Direcciones IP (IPv4 e IPv6)",
                description="Detecta IPs públicas y privadas",
                default_replacement="[IP_ELIMINADA]",
                enabled=True,
                category="Técnico",
            ),
            "credit_card": SanitizeRule(
                id="credit_card",
                name="Tarjetas de Crédito",
                description="Detecta números de tarjetas con formato estándar (4x4 dígitos)",
                default_replacement="[TARJETA_ELIMINADA]",
                enabled=False,
                category="Financiero",
            ),
            "api_key_token": SanitizeRule(
                id="api_key_token",
                name="Tokens, UUIDs y Claves API",
                description="Detecta UUIDs, Bearer tokens y claves de acceso",
                default_replacement="[TOKEN_ELIMINADO]",
                enabled=True,
                category="Técnico",
            ),
            "html_comments": SanitizeRule(
                id="html_comments",
                name="Comentarios ocultos (HTML/Markdown)",
                description="Elimina bloques de comentarios <!-- ... -->",
                default_replacement="",
                enabled=False,
                category="Metadatos",
            ),
            "yaml_frontmatter": SanitizeRule(
                id="yaml_frontmatter",
                name="Metadatos Frontmatter (YAML inicial)",
                description="Elimina el bloque de cabecera --- ... --- al inicio del archivo",
                default_replacement="",
                enabled=False,
                category="Metadatos",
            ),
        }

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> None:
        if rule_id in self.rules:
            self.rules[rule_id].enabled = enabled

    def apply_preset(self, preset_name: str) -> None:
        if preset_name in self.PRESETS:
            active_ids = set(self.PRESETS[preset_name])
            for r_id in self.rules:
                self.rules[r_id].enabled = (r_id in active_ids)

    def set_custom_words(self, words: List[str]) -> None:
        self.custom_words = [w.strip() for w in words if w.strip()]

    def set_geo_zones(self, zones: List[str]) -> None:
        self.geo_pattern = build_geo_pattern(zones)

    def set_custom_regex(self, regex_patterns: List[str]) -> None:
        compiled = []
        for p in regex_patterns:
            p = p.strip()
            if p:
                try:
                    compiled.append(re.compile(p, re.IGNORECASE))
                except re.error:
                    pass
        self.custom_regex = compiled

    def reset_pseudonyms(self) -> None:
        """Reinicia el mapeo de seudónimos acumulados."""
        self.pseudonym_map.clear()
        self.pseudonym_counters.clear()

    def export_pseudonyms_json(self, filepath: str) -> None:
        """Exporta la tabla de correspondencias a un archivo JSON seguro."""
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(self.pseudonym_map, f, indent=2, ensure_ascii=False)

    def _get_rep(self, rule_id: str) -> str:
        if self.mode == "delete":
            return ""
        return self.mask_tag or self.rules[rule_id].default_replacement

    def _get_entity_rep(self, category: str, rule_id: str, orig_val: str) -> str:
        """
        Retorna el reemplazo para una entidad, gestionando la seudonimización consistente si está activa.
        """
        if self.mode == "delete":
            return ""
        if self.consistent_pseudonyms or self.mode == "pseudonym":
            norm = " ".join(orig_val.split()).strip()
            if norm in self.pseudonym_map:
                return self.pseudonym_map[norm]
            cnt = self.pseudonym_counters.get(category, 0) + 1
            self.pseudonym_counters[category] = cnt
            tag = f"[{category}_{cnt}]"
            self.pseudonym_map[norm] = tag
            return tag
        return self._get_rep(rule_id)

    def sanitize(self, content: str) -> SanitizeResult:
        counts: Dict[str, int] = {}
        total_changes = 0
        changes_log: List[ChangeLogItem] = []

        def record_change(r_id: str, orig: str, rep: str):
            r_name = self.rules[r_id].name if r_id in self.rules else r_id
            changes_log.append(ChangeLogItem(rule_id=r_id, rule_name=r_name, original=orig, replacement=rep))

        # 0. Manejo de Frontmatter:
        frontmatter = ""
        body = content

        fm_match = re.match(r"\A(---\s*\n.*?\n---\s*\n?)", content, re.DOTALL)
        if fm_match:
            if self.rules.get("yaml_frontmatter") and self.rules["yaml_frontmatter"].enabled:
                body = content[len(fm_match.group(1)):]
                counts[self.rules["yaml_frontmatter"].name] = 1
                total_changes += 1
                record_change("yaml_frontmatter", fm_match.group(1)[:40] + "...", "")
            else:
                frontmatter = fm_match.group(1)
                body = content[len(frontmatter):]

        # 1. HTML Comments
        if self.rules.get("html_comments") and self.rules["html_comments"].enabled:
            pattern = re.compile(r"<!--.*?-->", re.DOTALL)
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["html_comments"].name] = len(matches)
                total_changes += len(matches)
                rep = self._get_rep("html_comments")
                for m in matches:
                    record_change("html_comments", m[:35] + ("..." if len(m) > 35 else ""), rep)
                body = pattern.sub(rep, body)

        # 2. DNI / NIE / CIF
        if self.rules.get("dni_nie_cif") and self.rules["dni_nie_cif"].enabled:
            pattern = re.compile(
                r"\b(?:[XYZxyz][\s.-]?\d{7}[\s.-]?[A-Za-z]|\d{8}[\s.-]?[A-Za-z]|[ABCDEFGHJKLMNPQRSUVWabcdefghjklmnpqrsuvw][\s.-]?\d{7}[\s.-]?[0-9A-Ja-j])\b"
            )
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["dni_nie_cif"].name] = len(matches)
                total_changes += len(matches)
                for m in matches:
                    rep = self._get_entity_rep("DNI", "dni_nie_cif", m)
                    record_change("dni_nie_cif", m, rep)
                    body = body.replace(m, rep)

        # 3. IBAN / Cuentas Bancarias
        if self.rules.get("iban") and self.rules["iban"].enabled:
            pattern_iban = re.compile(
                r"\bES\d{2}(?:[\s.-]?\d{4}){5}\b|"
                r"\bES\d{2}(?:[\s.-]?\d{4}){2}[\s.-]?\d{2}[\s.-]?(?:\d{4}[\s.-]?\d{6}|\d{10})\b|"
                r"\b[A-Z]{2}\d{2}(?:[\s.-]?[A-Za-z0-9]{4}){3,6}[\s.-]?[A-Za-z0-9]{1,4}\b"
            )
            matches = pattern_iban.findall(body)
            if matches:
                counts[self.rules["iban"].name] = len(matches)
                total_changes += len(matches)
                for m in matches:
                    rep = self._get_entity_rep("IBAN", "iban", m)
                    record_change("iban", m, rep)
                    body = body.replace(m, rep)

        # 4. Seguridad Social (NUSS / NAF)
        if self.rules.get("ssn_es") and self.rules["ssn_es"].enabled:
            pattern_ssn = re.compile(
                r"(?i)(?<=\b)(?:(?:NUSS|NAF|Seguridad\s+Social)\s*[:=]?\s*)?(?:\b\d{2}[\s./-]?\d{7,8}[\s./-]?\d{2}\b)"
            )
            matches = pattern_ssn.findall(body)
            if matches:
                counts[self.rules["ssn_es"].name] = len(matches)
                total_changes += len(matches)
                for m in matches:
                    rep = self._get_entity_rep("SSN", "ssn_es", m)
                    record_change("ssn_es", m, rep)
                    body = body.replace(m, rep)

        # 5. Matrículas de Vehículos
        if self.rules.get("license_plate") and self.rules["license_plate"].enabled:
            pattern_plate = re.compile(
                r"\b\d{4}[\s.-]?[B-DF-HJ-NPR-TV-Z]{3}\b|"
                r"\b(?:[A-Z]{1,2}[\s.-]?\d{4}[\s.-]?[A-Z]{1,2})\b"
            )
            matches = pattern_plate.findall(body)
            if matches:
                counts[self.rules["license_plate"].name] = len(matches)
                total_changes += len(matches)
                for m in matches:
                    rep = self._get_entity_rep("MATRICULA", "license_plate", m)
                    record_change("license_plate", m, rep)
                    body = body.replace(m, rep)

        # 5b. Números de agente (C.P./TIP/carné profesional, Instructor/Secretario) y pólizas:
        # se conserva la etiqueta y se sustituye solo el número.
        if self.rules.get("ref_numbers") and self.rules["ref_numbers"].enabled:
            pattern_ref = re.compile(
                r"(?i)\b((?:C\.\s?P\.?|T\.\s?I\.\s?P\.?|TIP|carn[eé]\s+profesional|Instructor|Secretario"
                r"|p[oó]liza(?:\s+de\s+seguro)?)\s*(?:n[ºo°]\.?)?\s*[:.]?\s*)"
                r"(\d{1,3}(?:\.\d{3})+|\d{4,10})\b"
            )
            ref_count = 0

            def replace_ref(match):
                nonlocal ref_count
                ref_count += 1
                rep = self._get_entity_rep("REFERENCIA", "ref_numbers", match.group(2))
                record_change("ref_numbers", match.group(2), rep)
                return match.group(1) + rep

            body = pattern_ref.sub(replace_ref, body)
            if ref_count:
                counts[self.rules["ref_numbers"].name] = ref_count
                total_changes += ref_count

        # 6. Nombres en Filiaciones e Identificaciones Policiales / Electorales
        if self.rules.get("filiation_names") and self.rules["filiation_names"].enabled:
            pattern = re.compile(
                r"(?i)\b(Identificado(?:\s+en\s+v[ií]a\s+p[uú]blica)?|Denunciante(?:\s+y/o\s+[a-záéíóúñ]+)?|filiad[oa](?:\s+como)?|el\s+que)\s+([A-ZÁÉÍÓÚÑa-záéíóúñ\s\-]{3,60}?)(?=,?\s+(?:nacid[oa]|con\s+DNI|con\s+NIE|hijo|pa[ií]s|de\s+nacionalidad))"
            )
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["filiation_names"].name] = len(matches)
                total_changes += len(matches)
                for m in matches:
                    name_orig = m[1].strip()
                    rep = self._get_entity_rep("PERSONA", "filiation_names", name_orig)
                    record_change("filiation_names", name_orig, rep)
                body = pattern.sub(lambda m: f"{m.group(1)} {self._get_entity_rep('PERSONA', 'filiation_names', m.group(2).strip())}", body)

        # 7. Nombres de Padres (Filiación familiar)
        if self.rules.get("parents_names") and self.rules["parents_names"].enabled:
            pattern = re.compile(
                r"(?i)\b(hij[oa]s?\s+de\s+)([A-ZÁÉÍÓÚÑa-záéíóúñ\s,yY]{3,60}?)(?=,?\s*(?:con\s+domicilio|nacid|con\s+DNI|con\s+NIE|vecin|tel[eé]fono|\n|\r|$))"
            )
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["parents_names"].name] = len(matches)
                total_changes += len(matches)
                for m in matches:
                    p_orig = m[1].strip()
                    rep = self._get_entity_rep("PERSONA", "parents_names", p_orig)
                    record_change("parents_names", p_orig, rep)
                if self.mode == "delete":
                    body = pattern.sub("", body)
                else:
                    body = pattern.sub(lambda m: f"{m.group(1)}{self._get_entity_rep('PERSONA', 'parents_names', m.group(2).strip())}", body)

        # 8. Domicilios y Direcciones Privadas
        if self.rules.get("addresses") and self.rules["addresses"].enabled:
            pattern = re.compile(
                # El domicilio puede seguir en la línea siguiente ("Calle De\nFraga, Nº 5"):
                # se corta en párrafo nuevo, línea '--', punto final o el siguiente dato.
                r"(?i)\b(con\s+domicilio\s+en\s+)([^\|\.]{4,120}?)"
                r"(?=,?\s*(?:tel[eé]fono|nacid[oa]|con\s+DNI|con\s+NIE|hij[oa]|\.(?:\s|$)|\n\s*\n|\n\s*-|\||$))"
            )
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["addresses"].name] = len(matches)
                total_changes += len(matches)
                for m in matches:
                    addr_orig = m[1].strip()
                    rep = self._get_entity_rep("DOMICILIO", "addresses", addr_orig)
                    record_change("addresses", addr_orig, rep)
                if self.mode == "delete":
                    body = pattern.sub("", body)
                else:
                    body = pattern.sub(lambda m: f"{m.group(1)}{self._get_entity_rep('DOMICILIO', 'addresses', m.group(2).strip())}", body)

            # Direcciones citadas en el relato ("en Calle De Fraga, Número 5, Piso P01 A"):
            # tipo de vía en mayúscula + nombre + número y piso opcionales.
            pattern_via = re.compile(
                r"\b(?:Calle|C/|Avda\.|Avenida|Plaza|Pza\.|Paseo|Camino|Carretera|Ctra\.|Ronda|Traves[ií]a|Glorieta|Urbanizaci[oó]n)"
                r"\s+(?:(?:[Dd]e|[Dd]el)\s+(?:(?:la|las|los|La|Las|Los)\s+)?)?"
                r"[A-ZÁÉÍÓÚÑ][\wáéíóúñ]*(?:\s+(?:(?:de|del|y)\s+(?:(?:la|las|los)\s+)?)?[A-ZÁÉÍÓÚÑ][\wáéíóúñ]*){0,3}"
                r"(?:\s*,?\s*(?:N[ºo°]\.?|[Nn][úu]m(?:ero)?\.?)\s*\d+\s*[A-Za-z]?\b)?"
                r"(?:\s*,?\s*(?:Piso|Planta|Puerta|Pta\.|Esc(?:alera)?\.?)?\s*(?:P\d{1,2}|\d{1,2}º)(?:\s+[A-Z]\b)?)?"
            )
            via_count = 0

            def replace_via(match):
                nonlocal via_count
                via_count += 1
                rep = self._get_entity_rep("DOMICILIO", "addresses", match.group(0))
                record_change("addresses", match.group(0), rep)
                return rep

            body = pattern_via.sub(replace_via, body)
            if via_count:
                name = self.rules["addresses"].name
                counts[name] = counts.get(name, 0) + via_count
                total_changes += via_count

        # 9. Fechas y Lugares de Nacimiento
        if self.rules.get("birth_details") and self.rules["birth_details"].enabled:
            pattern = re.compile(
                r"(?i)\b(nacid[oa]\s+en\s+)([A-ZÁÉÍÓÚÑa-záéíóúñ\s\(\)]{2,35}?),?\s+(?:el(?:\s+d[ií]a)?\s+)(\d{1,2}[\/\.-]\d{1,2}[\/\.-]\d{2,4})"
            )
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["birth_details"].name] = len(matches)
                total_changes += len(matches)
                for m in matches:
                    birth_orig = f"{m[1]} el {m[2]}"
                    rep = self._get_entity_rep("NACIMIENTO", "birth_details", birth_orig)
                    record_change("birth_details", birth_orig, rep)
                if self.mode == "delete":
                    body = pattern.sub("", body)
                else:
                    body = pattern.sub(lambda m: f"{m.group(1)}{self._get_entity_rep('NACIMIENTO', 'birth_details', f'{m.group(2)} el {m.group(3)}')}", body)

        # 9b. Zonas geográficas (antes de names_caps: 'CASTILLA LA MANCHA' no debe acabar como PERSONA)
        if self.geo_pattern and self.rules["geo_zones"].enabled:
            geo_count = 0

            def replace_geo(match):
                nonlocal geo_count
                geo_count += 1
                rep = self._get_entity_rep("ZONA", "geo_zones", match.group(0))
                record_change("geo_zones", match.group(0), rep)
                return rep

            body = self.geo_pattern.sub(replace_geo, body)
            if geo_count:
                counts[self.rules["geo_zones"].name] = geo_count
                total_changes += geo_count

        # 10. Nombres con Apellidos en Mayúsculas (Formato Mixto o Mayúsculas completas)
        if self.rules.get("names_caps") and self.rules["names_caps"].enabled:
            pattern_mixed = re.compile(
                r"\b(?:[A-ZÁÉÍÓÚÑ][a-záéíóúñ]+(?:\s+(?:de\s+(?:la\s+)?|del\s+)?[A-ZÁÉÍÓÚÑ][a-záéíóúñ]+)?)\s+(?:(?:DE\s+(?:LA\s+)?|DEL\s+)?[A-ZÁÉÍÓÚÑ]{2,}(?:\s+(?:DE\s+(?:LA\s+)?|DEL\s+)?[A-ZÁÉÍÓÚÑ]{2,})?)\b"
            )
            pattern_all_caps = re.compile(
                r"\b(?:[A-ZÁÉÍÓÚÑ]{3,}\s+(?:DE\s+(?:LA\s+)?|DEL\s+)?[A-ZÁÉÍÓÚÑ]{3,}(?:\s+(?:DE\s+(?:LA\s+)?|DEL\s+)?[A-ZÁÉÍÓÚÑ]{3,}){1,2})\b"
            )

            def is_official(text_str: str) -> bool:
                normalized = re.sub(r"\s+", " ", text_str).strip().upper()
                for keyword in EXCLUDED_OFFICIAL_KEYWORDS:
                    if keyword in normalized:
                        return True
                return False

            matches_mixed = pattern_mixed.findall(body)
            for m in matches_mixed:
                rep = self._get_entity_rep("PERSONA", "names_caps", m)
                record_change("names_caps", m, rep)
                body = body.replace(m, rep)

            def replace_all_caps(match):
                txt = match.group(0)
                if is_official(txt):
                    return txt
                rep = self._get_entity_rep("PERSONA", "names_caps", txt)
                record_change("names_caps", txt, rep)
                return rep

            all_caps_count = 0
            for m in pattern_all_caps.finditer(body):
                if not is_official(m.group(0)):
                    all_caps_count += 1
            body = pattern_all_caps.sub(replace_all_caps, body)

            total_name_matches = len(matches_mixed) + all_caps_count
            if total_name_matches > 0:
                counts[self.rules["names_caps"].name] = total_name_matches
                total_changes += total_name_matches

        # 11. Emails
        if self.rules.get("email") and self.rules["email"].enabled:
            pattern = re.compile(r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\b", re.IGNORECASE)
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["email"].name] = len(matches)
                total_changes += len(matches)
                for m in matches:
                    rep = self._get_entity_rep("EMAIL", "email", m)
                    record_change("email", m, rep)
                    body = body.replace(m, rep)

        # 12. Teléfonos
        if self.rules.get("phone") and self.rules["phone"].enabled:
            pattern = re.compile(
                r"(?i)(?<=\b)(?:(?:tel[eé]fonos?|tlf[s\.]?|m[oó]vil(?:es)?|tfno[s\.]?)\s*[:=]?\s*)?(?:\+34[\s.-]?)?(?:\b[6789]\d{2}[\s.-]?(?:\d{3}[\s.-]?\d{3}|\d{2}[\s.-]?\d{2}[\s.-]?\d{2})\b)"
            )
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["phone"].name] = len(matches)
                total_changes += len(matches)
                for m in matches:
                    rep = self._get_entity_rep("TELEFONO", "phone", m)
                    record_change("phone", m, rep)
                    body = body.replace(m, rep)

        # 13. Direcciones IP
        if self.rules.get("ip_address") and self.rules["ip_address"].enabled:
            pattern = re.compile(
                r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b|"
                r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"
            )
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["ip_address"].name] = len(matches)
                total_changes += len(matches)
                for m in matches:
                    rep = self._get_entity_rep("IP", "ip_address", m)
                    record_change("ip_address", m, rep)
                    body = body.replace(m, rep)

        # 14. Tarjetas de Crédito
        if self.rules.get("credit_card") and self.rules["credit_card"].enabled:
            pattern = re.compile(r"\b(?:\d{4}[ -]){3}\d{4}\b")
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["credit_card"].name] = len(matches)
                total_changes += len(matches)
                for m in matches:
                    rep = self._get_entity_rep("TARJETA", "credit_card", m)
                    record_change("credit_card", m, rep)
                    body = body.replace(m, rep)

        # 15. API Keys, Tokens y UUIDs
        if self.rules.get("api_key_token") and self.rules["api_key_token"].enabled:
            pattern = re.compile(
                r"(?i)\b(?:Bearer\s+[a-zA-Z0-9_\-\.]{15,}|"
                r"(?:api[_\-]?key|access[_\-]?token|secret[_\-]?key|auth[_\-]?token|private[_\-]?key)\s*[:=]\s*['\"]?[a-zA-Z0-9_\-\.]{12,}['\"]?|"
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b"
            )
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["api_key_token"].name] = len(matches)
                total_changes += len(matches)
                for m in matches:
                    rep = self._get_entity_rep("TOKEN", "api_key_token", m)
                    record_change("api_key_token", m, rep)
                    body = body.replace(m, rep)

        # 16. Términos personalizados
        if self.custom_words:
            custom_count = 0
            for word in self.custom_words:
                esc_word = re.escape(word)
                pattern = re.compile(rf"\b{esc_word}\b", re.IGNORECASE)
                matches = pattern.findall(body)
                if matches:
                    c = len(matches)
                    custom_count += c
                    rep = "" if self.mode == "delete" else (self.mask_tag or "[DATO_PERSONALIZADO]")
                    for m in matches:
                        record_change("custom_words", m, rep)
                    body = pattern.sub(rep, body)
            if custom_count > 0:
                counts["Palabras Personalizadas"] = custom_count
                total_changes += custom_count

        # 17. Regex personalizados
        if self.custom_regex:
            regex_custom_count = 0
            for r_pattern in self.custom_regex:
                matches = r_pattern.findall(body)
                if matches:
                    c = len(matches)
                    regex_custom_count += c
                    rep = "" if self.mode == "delete" else (self.mask_tag or "[REDACTADO]")
                    for m in matches:
                        record_change("custom_regex", m, rep)
                    body = r_pattern.sub(rep, body)
            if regex_custom_count > 0:
                counts["Regex Personalizados"] = regex_custom_count
                total_changes += regex_custom_count

        final_text = frontmatter + body

        return SanitizeResult(
            original_text=content,
            cleaned_text=final_text,
            matches_count=counts,
            total_changes=total_changes,
            changes_log=changes_log,
            pseudonym_map=dict(self.pseudonym_map),
        )
