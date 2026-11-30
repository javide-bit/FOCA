"""
sanitizer.py - Motor robusto de sanitización y anonimización de texto en Markdown sin conexión.
Especializado en protección de documentos oficiales, electorales, policiales y notas privadas.
Soporta sustitución por etiquetas, borrado y seudonimización consistente (PERSONA_1, PERSONA_2...).
"""

APP_VERSION = "2.1"  # versión única de FOCA (GUI, CLI, certificado y build)

import json
import re
import unicodedata
from urllib.parse import unquote
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Pattern, Tuple, Optional, Callable, Any

from markdown_links import ajustar_enfasis, proteger_urls, quitar_adjuntos_visuales, restaurar_urls, texto_para_nombres
from name_variants import nombre_regnal_en_url, variantes_regnales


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
    "HACIENDA", "REDACCION", "REDACCIÓN", "FISCALIA", "FISCALÍA", "UBICACION", "UBICACIÓN",
    "INTERIOR", "INFORMACION", "INFORMACIÓN",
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
_GEO_ACCENTS = str.maketrans("áàéèíïóòúü", "aaeeiioouu")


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


NER_MODEL = "es_core_news_md"
_ner_cache: Dict[str, Any] = {}

# Marcas de plataformas comunes que el modelo puede etiquetar como PER al
# aparecer aisladas. Las demás se reconocen por el contexto o la etiqueta ORG.
_PLATFORM_BRANDS = {
    "amazon", "ebay", "facebook", "instagram", "linkedin", "netflix",
    "spotify", "tiktok", "whatsapp", "youtube", "monzo", "deepseek", "netcup",
}
_NONPERSON_WORDS = {
    "ascendencia", "caballero", "consorte", "controversias", "descendencia",
    "excentricidades", "familia", "fallecimiento", "hijo", "hijos", "king", "lalla", "madre",
    "moulay", "mulay", "nacido", "nacimiento", "opresion", "padre", "predecesor",
    "prince", "princesa", "princess", "principe", "queen", "ramadan", "reina", "reinado",
    "reine", "religion", "residencia", "rey", "roi", "salud", "sidi", "sucesion", "sucesor",
    "sultan", "suni", "titulos",
}
_ORG_SUFFIX = re.compile(r"\s+(?:S\.?\s*[AL]\.?\s*U?\.?|S\.?\s*R\.?\s*L\.?)$", re.I)
_ORG_CONTEXT = re.compile(r"\b(?:la|una|su|dicha)\s+(?:empresa|marca|compa[ñn][ií]a|plataforma)\s+[«‘'\"]?$", re.I)
_ORG_DESCRIPTION = re.compile(r"\s*(?:,\s*(?:el|un)\s+(?:mayor\s+)?banco\b|\.\s*(?:ISBN|OCLC)\b)", re.I)
_ORG_TERMS = re.compile(
    r"\b(?:European Commission|Digital Services(?: Coordinators?)?|Publishing DSA|"
    r"Demain Online|Monzo Bank)\b", re.I
)
_TECH_LABEL = re.compile(
    r"\b(?:osint|osintomati(?:co(?:ps)?)?|bot|bots|phishing|polling|username|lang|"
    r"(?:get|share|user|chat|message) id|enlaconsola|en la consola|derecha|izquierda|rocafonda|"
    r"tirando del hilo|see you next year)\b"
)
_PROFILE_NEAR = re.compile(r"\b(?:seguidores|seguidos|followers|following|publicaciones|add to contacts)\b", re.I)
_PROFILE_SLUG = re.compile(r"(?i)(?<![\w@])(?:\d+[a-z][\w.]{3,24}|[a-z][a-z_.]{2,22}\d{2,}[a-z0-9_.]*)\b")
_SOCIAL_URL = re.compile(r"(?i)^https?://(?:www\.)?(?:linkedin\.com/(?:in|pub)/|instagram\.com/(?!p/|reel/|explore/)|"
                         r"(?:t\.me|twitter\.com|x\.com)/(?!share/|intent/))[^/?#]+")
_SERVICE_TOKEN = re.compile(r"(?i)(?<!\w)\d{7,15}[ \t]*[:;][ \t]*(?=[a-z0-9_-]*[a-z])"
                            r"[a-z0-9_-]{7,}(?:\.{2,3}|…)?(?![\w-])")
_DISTINCTION = re.compile(r"\b(?:real|distinguida|imperial)\s+orden\b", re.I)
_ALIAS_LINK = re.compile(
    r"\s*,?\s*(?:(?:(?:tambi[eé]n\s+)?conocid[oa]\s+como|apodad[oa]|alias)\s+[«‘'\"]?|"
    r"\(\s*desde\s+entonces[\s;]+)\s*", re.I
)
_NAME_WORD = re.compile(r"[^\W\d_]+")
_NAME_TAIL = re.compile(r"(?:\s+(?:de|del|la|el|en|of|the))+$", re.I)
_ROYAL_RELATIVE = re.compile(
    r"(?i:\b(?:pr[ií]ncipe|princesa)(?:[ \t]+hereder[oa])?)[ \t]+"
    r"(?P<name>(?:Moulay|Mulay|Lalla)[ \t]+[A-ZÁÉÍÓÚÑ][^\W\d_]+)"
)
_BIB_AUTHOR = re.compile(
    r"\b\d{1,3}\.[ \t]+(?P<name>(?P<surname>[A-ZÁÉÍÓÚÜÑ][^\W\d_]+(?:[-’'][^\W\d_]+)*)[ \t]*,"
    r"[ \t]*(?P<given>[A-ZÁÉÍÓÚÜÑ][^\W\d_]+(?:[ \t]+[A-ZÁÉÍÓÚÜÑ][^\W\d_]+){0,2}))"
    r"(?=[ \t]*\(\d{1,4}(?:[ \t]+de\b|\)))"
)
_PLACE_CONTEXT = re.compile(
    r"\b(?:(?:ciudad|provincia|municipio|pueblo|localidad|regi[oó]n|barrio)\s+de|en|desde|hacia|hasta)\s*$", re.I
)
_CAPITAL_NAME = r"[A-ZÁÉÍÓÚÜÑ][A-ZÁÉÍÓÚÜÑ'’\-]+"
_BYLINE = re.compile(
    rf"(?m)^(?P<prefix>[^\n·|]+[·|][^\n·|]+[·|][ \t]*\d{{1,2}}[/-]\d{{1,2}}[/-]\d{{2,4}}[ \t]*[·|][ \t]*"
    rf"|[ \t]*(?:#{{1,6}}[ \t]+)?[Pp]or[ \t]+)"
    rf"(?P<name>{_CAPITAL_NAME}(?:[ \t]+{_CAPITAL_NAME}){{1,4}})(?=[ \t]*(?:\(|[·|]|\r?$))"
)
_DESCRIPTIVE_HEADING = re.compile(r"^#{1,6}[ \t]+(?:(?:EL|LA|LOS|LAS|UN|UNA)\b|[^\r\n]*\d)", re.M)
_BIRTH_DETAILS = re.compile(
    r"(?i)\b(nacid[oa]\s+en\s+)([A-ZÁÉÍÓÚÑa-záéíóúñ\s\(\)]{2,35}?),?\s+"
    r"(?:el(?:\s+d[ií]a)?\s+)(\d{1,2}[\/\.-]\d{1,2}[\/\.-]\d{2,4})"
)
_IBAN_PATTERN = re.compile(
    r"\bES\d{2}(?:[\s.-]?\d{4}){5}\b|"
    r"\bES\d{2}(?:[\s.-]?\d{4}){2}[\s.-]?\d{2}[\s.-]?(?:\d{4}[\s.-]?\d{6}|\d{10})\b|"
    r"\b[A-Z]{2}\d{2}(?:[\s.-]?[A-Za-z0-9]{4}){3,6}[\s.-]?[A-Za-z0-9]{1,4}\b"
)
_LICENSE_PLATE_PATTERN = re.compile(
    r"\b\d{4}[\s.-]?[B-DF-HJ-NPR-TV-Z]{3}\b|"
    r"\b(?:[A-Z]{1,2}[\s.-]?\d{4}[\s.-]?[A-Z]{1,2})\b"
)
_EMAIL_PATTERN = re.compile(r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\b", re.IGNORECASE)


def _name_key(text: str) -> str:
    plain = unicodedata.normalize("NFC", text.casefold()).translate(_GEO_ACCENTS)
    return " ".join(_NAME_WORD.findall(plain))


def _missing_letter(shorter: str, longer: str) -> bool:
    if len(shorter) < 7 or len(longer) != len(shorter) + 1 or shorter[:3] != longer[:3]:
        return False
    first_change = next((i for i, (a, b) in enumerate(zip(shorter, longer)) if a != b), len(shorter))
    return shorter[first_change:] == longer[first_change + 1:]


def _given_name_typo(variant: str, original: str) -> bool:
    return (len(original) >= 8 and len(variant) == len(original) + 1
            and variant[:2] == original[:2] and variant[-1] == variant[-2]
            and sum(a != b for a, b in zip(variant[:-1], original)) <= 1)


def _middle_name_ocr(name, names, body):
    parts = name.split()
    if len(parts) != 3 or len(parts[1]) < 4:
        return None
    first, middle, last = parts
    candidates = set()
    for other in names:
        words = other.split()
        if len(words) != 3 or words[0] != first or words[2] != last:
            continue
        correct = words[1]
        if (len(correct) == len(middle) + 1
                and any(correct[:i] + correct[i + 1:] == middle for i in range(len(correct)))
                and len(re.findall(rf"\b{re.escape(correct)}\b", body, re.I)) >= 2):
            candidates.add(other)
    return next(iter(candidates)) if len(candidates) == 1 else None


def _person_targets(body: str, entities) -> Dict[str, str]:
    """Relaciona variantes de nombre y alias que identifican a una única persona."""
    names = [(e, _name_key(e.text)) for e in entities]
    full_names = Counter(name for _, name in names if " " in name)
    repeated_by_tail = defaultdict(list)
    for name, count in full_names.items():
        first, tail = name.split(" ", 1)
        if count >= 2:
            repeated_by_tail[tail].append(first)

    identities = {}
    transliterations = defaultdict(set)
    for name in full_names:
        prefix, rest = name.split(" ", 1)
        if prefix == "lalla" and len(rest) >= 6 and " " not in rest:
            transliterations[rest.replace("y", "j")].add(name)
    for root, spellings in transliterations.items():
        if len(spellings) > 1:
            identities.update({name: f"lalla {root}" for name in spellings})

    for name, count in full_names.items():
        first, rest = name.split(" ", 1)
        # Una inicial duplicada por el OCR cuenta como variante solo si el
        # nombre completo, con todos los demás componentes iguales, está presente.
        without_duplicate = f"{first[1:]} {rest}"
        if len(first) >= 4 and first[0] == first[1] and without_duplicate in full_names:
            identities[name] = without_duplicate
        elif count == 1:
            middle_variant = _middle_name_ocr(name, full_names, body)
            candidates = [candidate for candidate in repeated_by_tail[rest] if _given_name_typo(first, candidate)]
            if middle_variant:
                identities[name] = middle_variant
            elif len(candidates) == 1:
                identities[name] = f"{candidates[0]} {rest}"

    for (previous, name), (current, alias) in zip(names, names[1:]):
        if name != alias and _ALIAS_LINK.fullmatch(body[previous.end_char:current.start_char]):
            identities[alias] = identities.get(name, name)

    owners = defaultdict(set)
    spellings = defaultdict(set)
    for entity, name in names:
        if name in full_names:
            for part in _NAME_WORD.findall(entity.text):
                word = _name_key(part)
                if len(word) >= 4 and word not in _PLATFORM_BRANDS and word not in _NONPERSON_WORDS:
                    owners[word].add(identities.get(name, name))
                    spellings[word].add(part)

    unique_aliases = {word: next(iter(groups)) for word, groups in owners.items() if len(groups) == 1}
    # Una letra omitida en un apellido largo solo se corrige con un único
    # apellido compatible y si la grafía abreviada se repite en el documento.
    surnames = defaultdict(list)
    for name in full_names:
        surname = name.rsplit(" ", 1)[-1]
        if len(surname) >= 8 and surname in unique_aliases and surname not in _PLATFORM_BRANDS:
            surnames[surname[:3]].append(surname)
    words = Counter(word for word in _NAME_WORD.findall(body) if word[0].isupper()) if surnames else Counter()
    for word, count in words.items():
        key = _name_key(word)
        if count < 2 or key in owners or key in _PLATFORM_BRANDS:
            continue
        candidates = {surname for surname in surnames[key[:3]] if _missing_letter(key, surname)}
        if len(candidates) == 1:
            unique_aliases[key] = unique_aliases[next(iter(candidates))]
            spellings[key].add(word)

    targets = {part: identity for word, identity in unique_aliases.items() for part in spellings[word]}
    for entity, name in names:
        targets[" ".join(entity.text.split())] = identities.get(name, unique_aliases.get(name, name))
    return targets


def _match_names(text, names):
    if not names:
        return []
    patterns = [r"[ \t]+".join(map(re.escape, name.split()))
                for name in sorted(names, key=lambda name: (-len(name), name))]
    return re.finditer(r"(?<!\w)(?:" + "|".join(patterns) + r")(?!\w)", text)


@dataclass
class NameMention:
    text: str
    start_char: int
    end_char: int


def cargar_ner():
    """Modelo spaCy local (sin red), cargado una sola vez. None si no está instalado:
    las reglas de nombres siguen funcionando solo con regex."""
    if "nlp" not in _ner_cache:
        try:
            import spacy
            _ner_cache["nlp"] = spacy.load(NER_MODEL, exclude=["parser", "lemmatizer"])
        except Exception:
            _ner_cache["nlp"] = None
    return _ner_cache["nlp"]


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
    path_name_pattern: Optional[Pattern] = None

    def path_contains_name(self, path: str) -> bool:
        return bool(self.path_name_pattern and self.path_name_pattern.search(_name_key(unquote(path))))


class MarkdownSanitizer:
    RULE_ORDER = [
        "yaml_frontmatter",
        "html_comments",
        "visual_assets",
        "dni_nie_cif",
        "iban",
        "ssn_es",
        "license_plate",
        "ref_numbers",
        "account_identifiers",
        "filiation_names",
        "parents_names",
        "addresses",
        "birth_details",
        "geo_zones",
        "names_ner",
        "names_caps",
        "email",
        "phone",
        "ip_address",
        "credit_card",
        "api_key_token",
    ]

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
        self._pseudonyms_by_identity: Dict[Tuple[str, str], str] = {}

    def sanitize_batch(self, contents, *, police=None, seed_path=None, registry_path=None,
                       orgs="anonimizar", atestado=False, carnes=None):
        from police_batch import sanitize_batch

        return sanitize_batch(self, contents, police=police, seed_path=seed_path,
                              registry_path=registry_path, orgs=orgs, atestado=atestado,
                              carnes=carnes)

    def _build_default_rules(self) -> Dict[str, SanitizeRule]:
        return {
            "visual_assets": SanitizeRule(
                "visual_assets", "Imágenes y adjuntos sin revisión visual",
                "Retira las referencias a imágenes y otros adjuntos antes de compartir el texto",
                "", category="General",
            ),
            "account_identifiers": SanitizeRule(
                "account_identifiers", "Identificadores de cuenta, rutas y seguimiento",
                "Oculta usuarios, perfiles, identificadores de mensajería, rutas personales y números de seguimiento",
                "[IDENTIFICADOR_ELIMINADO]", category="Personal",
            ),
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
                category="Personal",
            ),
            "names_ner": SanitizeRule(
                id="names_ner",
                name="Nombres en Texto Corrido (IA local)",
                description="Modelo de lenguaje offline: detecta 'Antonio Rodríguez' o 'Alvise' en prosa y no confunde marcas ni empresas con personas",
                default_replacement="[NOMBRE_ELIMINADO]",
                enabled=True,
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
                category="Metadatos",
            ),
            "yaml_frontmatter": SanitizeRule(
                id="yaml_frontmatter",
                name="Metadatos Frontmatter (YAML inicial)",
                description="Elimina el bloque de cabecera --- ... --- al inicio del archivo",
                default_replacement="",
                category="Metadatos",
            ),
        }

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> None:
        if rule_id in self.rules:
            self.rules[rule_id].enabled = enabled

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
        self._pseudonyms_by_identity.clear()

    def export_pseudonyms_json(self, filepath: str) -> None:
        """Exporta la tabla de correspondencias a un archivo JSON seguro."""
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(self.pseudonym_map, f, indent=2, ensure_ascii=False)

    def _get_rep(self, rule_id: str) -> str:
        if self.mode == "delete":
            return ""
        return self.mask_tag or self.rules[rule_id].default_replacement

    def _get_entity_rep(self, category: str, rule_id: str, orig_val: str,
                        identity: Optional[str] = None) -> str:
        """
        Retorna el reemplazo para una entidad, gestionando la seudonimización consistente si está activa.
        """
        if self.mode == "delete":
            return ""
        if self.consistent_pseudonyms or self.mode == "pseudonym":
            surface = " ".join(orig_val.split())
            if identity is None:
                identity = _name_key(surface) if category == "PERSONA" else surface
            key = (category, identity)
            tag = self._pseudonyms_by_identity.get(key)
            if tag is None:
                cnt = self.pseudonym_counters.get(category, 0) + 1
                self.pseudonym_counters[category] = cnt
                tag = f"[{category}_{cnt}]"
                self._pseudonyms_by_identity[key] = tag
            self.pseudonym_map[surface] = tag
            return tag
        return self._get_rep(rule_id)

    def sanitize(self, content: str) -> SanitizeResult:
        return self.sanitize_batch([content]).results[0]

    def _sanitize_generic(self, content: str) -> SanitizeResult:
        counts: Dict[str, int] = {}
        total_changes = 0
        changes_log: List[ChangeLogItem] = []

        def record_change(r_id: str, orig: str, rep: str):
            r_name = self.rules[r_id].name if r_id in self.rules else r_id
            changes_log.append(ChangeLogItem(rule_id=r_id, rule_name=r_name, original=orig, replacement=rep))

        def record_counted(rule_id, original, replacement):
            nonlocal total_changes
            label = self.rules[rule_id].name
            counts[label] = counts.get(label, 0) + 1
            total_changes += 1
            record_change(rule_id, original, replacement)

        def hide_group(pattern, text, rule_id, category, *, group=0):
            def replace(match):
                value = match[group]
                tag = self._get_entity_rep(category, rule_id, value)
                record_counted(rule_id, value, tag)
                start = match.start(group) - match.start()
                end = match.end(group) - match.start()
                return match[0][:start] + tag + match[0][end:]
            return pattern.sub(replace, text)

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

        if self.rules["visual_assets"].enabled:
            body = quitar_adjuntos_visuales(body, lambda original, caption: record_counted("visual_assets", original, caption))

        body, urls = proteger_urls(body)

        # Los identificadores deben salir antes de que otra regla divida su valor.
        if self.rules["api_key_token"].enabled:
            body = hide_group(_SERVICE_TOKEN, body, "api_key_token", "TOKEN")

        if self.rules["account_identifiers"].enabled:
            patterns = (
                (r"(?i)\b[A-Z]:[\\/]+users[\\/]+([^\\/<>|\s]+)(?=[\\/])", "USUARIO", 1),
                (r"(?i)\b(?:linkedin\.com[\\/]+(?:in|pub)|in[ \t]+in)[ \t]*[\\/]+([\w.-]+)", "USUARIO", 1),
                (r"(?i)(?<![\w.@+%-])@([a-z0-9_][a-z0-9_.]{2,29})(?![\w.])", "USUARIO", 0),
                (r"(?i)\bchat[ \t]*:[^()\n]{1,100}?\((-\d{6,16})\)", "CHAT", 1),
                (r"(?i)\b(?:user|chat|account)[ _-]*id[ \t]*[:=][ \t]*(-?\d{6,16})(?!\d)", "CHAT", 1),
                (r"(?i)\b(?:c[oó]digo|n[uú]mero|n[.ºo]+)?[ \t]*(?:de[ \t]+)?seguimiento(?:[ \t]+del?[ \t]+env[ií]o)?"
                 r"[ \t:*]*(?:\n[ \t]*)?([a-z0-9-]{10,32})(?![\w-])", "SEGUIMIENTO", 1),
                (r"(?i)\b(?:c[oó]digo[ \t]+postal|postal[ \t]+code)[ \t:]*([0-5]\d{4})(?!\d)", "ZONA", 1),
            )
            profile_aliases = {m[0] for m in _PROFILE_SLUG.finditer(body)
                               if _PROFILE_NEAR.search(body[max(0, m.start()-160):m.end()+160])}
            if profile_aliases:
                aliases = re.compile(r"(?<![\w@])(?:" + "|".join(map(re.escape, sorted(profile_aliases, key=len, reverse=True)))
                                     + r")(?![\w.])", re.I)
                body = hide_group(aliases, body, "account_identifiers", "USUARIO")
            for pattern, category, group in patterns:
                body = hide_group(re.compile(pattern), body, "account_identifiers", category, group=group)

        # 2. DNI / NIE / CIF
        if self.rules.get("dni_nie_cif") and self.rules["dni_nie_cif"].enabled:
            pattern = re.compile(
                r"\b(?:(?P<soporte>(?i:n[úu]mero\s+de\s+soporte)\s*[:=]?\s*)"
                r"(?P<codigo_soporte>[A-Za-z][\s.-]?\d{8})|"
                r"(?P<documento>[XYZxyz][\s.-]?\d{7}[\s.-]?[A-Za-z]|\d{8}[\s.-]?[A-Za-z]|"
                r"[ABCDEFGHJKLMNPQRSUVWabcdefghjklmnpqrsuvw][\s.-]?\d{7}[\s.-]?[0-9A-Ja-j]))\b"
            )

            def replace_dni(match):
                value = match.group("codigo_soporte") or match.group("documento")
                identity = re.sub(r"[\s.-]", "", value).upper()
                rep = self._get_entity_rep("DNI", "dni_nie_cif", value, identity)
                record_change("dni_nie_cif", value, rep)
                return (match.group("soporte") or "") + rep

            body, dni_count = pattern.subn(replace_dni, body)
            if dni_count:
                counts[self.rules["dni_nie_cif"].name] = dni_count
                total_changes += dni_count

        # 3. IBAN / Cuentas Bancarias
        if self.rules.get("iban") and self.rules["iban"].enabled:
            matches = _IBAN_PATTERN.findall(body)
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
            matches = _LICENSE_PLATE_PATTERN.findall(body)
            if matches:
                counts[self.rules["license_plate"].name] = len(matches)
                total_changes += len(matches)
                for m in matches:
                    rep = self._get_entity_rep("MATRICULA", "license_plate", m)
                    record_change("license_plate", m, rep)
                    body = body.replace(m, rep)

        # 5b. Referencias de agente, pólizas y recibos: conservar el rótulo del campo.
        if self.rules.get("ref_numbers") and self.rules["ref_numbers"].enabled:
            pattern_ref = re.compile(
                r"(?i)\b((?:C\.\s?P\.?|T\.\s?I\.\s?P\.?|TIP|carn[eé]\s+profesional|Instructor|Secretario"
                r"|p[oó]liza(?:\s+de\s+seguro)?)\s*(?:n[ºo°]\.?)?\s*[:.]?\s*)"
                r"(\d{1,3}(?:\.\d{3})+|\d{4,10})\b"
            )
            pattern_payment = re.compile(
                r"(?i)\b((?:(?:payment|receipt)[ \t]+(?:number|id)|"
                r"n[úu]mero[ \t]+de[ \t]+(?:pago|recibo))[ \t]*[*:]*[ \t\n]*)"
                r"((?=[A-Z0-9-]*\d)[A-Z0-9]+(?:-[A-Z0-9]+)*)\b"
            )
            ref_count = 0

            def replace_ref(match):
                nonlocal ref_count
                ref_count += 1
                number = match.group(2)
                rep = self._get_entity_rep("REFERENCIA", "ref_numbers", number, number.replace(".", ""))
                record_change("ref_numbers", number, rep)
                return match.group(1) + rep

            body = pattern_ref.sub(replace_ref, body)
            body = pattern_payment.sub(
                lambda m: replace_ref(m) if len(m[2]) >= 6 else m[0], body
            )
            if ref_count:
                counts[self.rules["ref_numbers"].name] = ref_count
                total_changes += ref_count

        # 6. Nombres en Filiaciones e Identificaciones Policiales / Electorales
        if self.rules.get("filiation_names") and self.rules["filiation_names"].enabled:
            pattern = re.compile(
                r"(?i)\b((?:Identificado(?:\s+en\s+v[ií]a\s+p[uú]blica)?|Denunciante(?:\s+y/o\s+[a-záéíóúñ]+)?|"
                r"filiad[oa](?:\s+como)?|el\s+que|acredita\s+ser)\s+)"
                r"([a-záéíóúüñ][a-záéíóúüñ\s'’\-]{1,58}?[a-záéíóúüñ])"
                r"(?=\s*,?\s+(?:nacid[oa]|con\s+DNI|con\s+NIE|hij[oa]|pa[ií]s|de\s+nacionalidad)\b)"
            )

            def replace_filiation(match):
                name = match.group(2)
                rep = self._get_entity_rep("PERSONA", "filiation_names", name)
                record_change("filiation_names", name, rep)
                return match.group(1) + rep

            body, filiation_count = pattern.subn(replace_filiation, body)
            if filiation_count:
                counts[self.rules["filiation_names"].name] = filiation_count
                total_changes += filiation_count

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
            pattern = _BIRTH_DETAILS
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
                value = match.group(0)
                identity = re.sub(r"[\s-]+", " ", value.casefold().translate(_GEO_ACCENTS))
                rep = self._get_entity_rep("ZONA", "geo_zones", value, identity)
                record_change("geo_zones", value, rep)
                return rep

            body = self.geo_pattern.sub(replace_geo, body)
            if geo_count:
                counts[self.rules["geo_zones"].name] = geo_count
                total_changes += geo_count

        # 9c. Nombres en texto corrido con NER local. El mismo análisis da las entidades que NO son
        # persona (marcas, empresas, lugares) para vetarlas en names_caps.
        ner_on = self.rules["names_ner"].enabled
        caps_on = self.rules["names_caps"].enabled
        no_persona: set = set()
        view = texto_para_nombres(body)
        known_variants = variantes_regnales(view) if ner_on else {}
        authors = {" ".join(m["name"].split()):
                   _name_key(f'{m["given"]} {m["surname"]}')
                   for m in _BIB_AUTHOR.finditer(view)} if ner_on else {}

        def es_no_persona(txt: str) -> bool:
            key = _name_key(txt)
            return (key in no_persona or key in _PLATFORM_BRANDS or key in _NONPERSON_WORDS
                    or bool(_ORG_TERMS.search(txt)) or bool(_TECH_LABEL.search(key))
                    or bool(_ORG_SUFFIX.search(txt)) or bool(_DISTINCTION.search(txt)))

        nlp = cargar_ner() if (ner_on or caps_on) else None
        if nlp is not None:
            nlp.max_length = max(nlp.max_length, len(body) + 1)
            doc = nlp(view)
            others = [e for e in doc.ents if e.label_ != "PER" or _ORG_SUFFIX.search(e.text)
                      or _ORG_TERMS.search(e.text) or _name_key(e.text) in _PLATFORM_BRANDS
                      or _TECH_LABEL.search(_name_key(e.text))
                      or _ORG_DESCRIPTION.match(view, e.end_char)
                      or _ORG_CONTEXT.search(view[max(0, e.start_char - 32):e.start_char])]
            no_persona = {_name_key(e.text) for e in others}
        else:
            doc = None
            others = []

        if ner_on:
            relatives = {" ".join(m["name"].split()): _name_key(m["name"])
                         for m in _ROYAL_RELATIVE.finditer(view)}
            personas = []
            if doc is not None:
                for e in doc.ents:
                    nombre = _NAME_TAIL.sub("", e.text.strip())
                    # PROPN descarta verbos a inicio de frase ('Conduce') que el NER toma por persona
                    if (e.label_ == "PER" and len(nombre) >= 3 and nombre[0].isupper()
                            and any(t.pos_ == "PROPN" for t in e)
                            and not es_no_persona(nombre)
                            and not variantes_regnales(nombre)
                            and not re.search(r"[\d\[\]|#]", nombre)
                            and not any(k in nombre.upper() for k in EXCLUDED_OFFICIAL_KEYWORDS)):
                        start = e.start_char + len(e.text) - len(e.text.lstrip())
                        personas.append(NameMention(nombre, start, start + len(nombre)))

            definite_targets = known_variants | authors | relatives
            targets = _person_targets(view, personas) | definite_targets
            if targets:
                definite = list(_match_names(view, [name for name in definite_targets if " " in name]))
                lexical_view = list(view)
                for match in definite:
                    lexical_view[match.start():match.end()] = "|" * len(match[0])
                remaining = _match_names("".join(lexical_view), targets)
                protected = iter(others)
                other = next(protected, None)
                changes = []

                for match in sorted([*definite, *remaining], key=lambda m: m.start()):
                    while other is not None and other.end_char <= match.start():
                        other = next(protected, None)
                    spelling = " ".join(match[0].split())
                    identity = targets[spelling]
                    name = body[match.start():match.end()]
                    if "][" in name or "](" in name or "\ue000" in name:
                        continue
                    if spelling not in definite_targets and other is not None and other.start_char < match.end():
                        surname = identity.rsplit(" ", 1)[-1]
                        key = _name_key(spelling)
                        if not (other.label_ == "LOC" and other.start_char == match.start()
                                and other.end_char == match.end() and " " in identity
                                and (key == surname or _missing_letter(key, surname))
                                and not _PLACE_CONTEXT.search(view[max(0, match.start() - 40):match.start()])):
                            continue
                    rep = self._get_entity_rep("PERSONA", "names_ner", spelling, identity)
                    record_change("names_ner", name, rep)
                    start, end = ajustar_enfasis(body, match.start(), match.end())
                    changes.append((start, end, rep))

                for start, end, rep in reversed(changes):
                    body = body[:start] + rep + body[end:]
                if changes:
                    counts[self.rules["names_ner"].name] = len(changes)
                    total_changes += len(changes)

        # 10. Nombres con Apellidos en Mayúsculas (Formato Mixto o Mayúsculas completas)
        if self.rules.get("names_caps") and self.rules["names_caps"].enabled:
            pattern_mixed = re.compile(
                r"\b(?:[A-ZÁÉÍÓÚÑ][a-záéíóúñ]+(?:[ \t]+(?:de[ \t]+(?:la[ \t]+)?|del[ \t]+)?[A-ZÁÉÍÓÚÑ][a-záéíóúñ]+)?)[ \t]+(?:(?:DE[ \t]+(?:LA[ \t]+)?|DEL[ \t]+)?[A-ZÁÉÍÓÚÑ]{2,}(?:[ \t]+(?:DE[ \t]+(?:LA[ \t]+)?|DEL[ \t]+)?[A-ZÁÉÍÓÚÑ]{2,})?)\b"
            )
            pattern_all_caps = re.compile(
                r"\b(?:[A-ZÁÉÍÓÚÑ]{3,}[ \t]+(?:DE[ \t]+(?:LA[ \t]+)?|DEL[ \t]+)?[A-ZÁÉÍÓÚÑ]{3,}(?:[ \t]+(?:DE[ \t]+(?:LA[ \t]+)?|DEL[ \t]+)?[A-ZÁÉÍÓÚÑ]{3,}){1,2})\b"
            )

            def is_official(text_str: str) -> bool:
                normalized = re.sub(r"\s+", " ", text_str).strip().upper()
                for keyword in EXCLUDED_OFFICIAL_KEYWORDS:
                    if keyword in normalized:
                        return True
                return False

            total_name_matches = 0

            def redact_name(txt):
                nonlocal total_name_matches
                if is_official(txt) or es_no_persona(txt):
                    return txt
                rep = self._get_entity_rep("PERSONA", "names_caps", txt)
                record_change("names_caps", txt, rep)
                total_name_matches += 1
                return rep

            body = _BYLINE.sub(lambda m: m["prefix"] + redact_name(m["name"]), body)
            body = pattern_mixed.sub(lambda m: redact_name(m.group()), body)

            def replace_caps(match):
                line_start = body.rfind("\n", 0, match.start()) + 1
                if _DESCRIPTIVE_HEADING.match(body, line_start):
                    return match.group()
                return redact_name(match.group())

            body = pattern_all_caps.sub(replace_caps, body)
            if total_name_matches > 0:
                counts[self.rules["names_caps"].name] = total_name_matches
                total_changes += total_name_matches

        # 11. Emails
        if self.rules.get("email") and self.rules["email"].enabled:
            matches = _EMAIL_PATTERN.findall(body)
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
            last_four = re.compile(r"(?i)\b((?:master[ \t]*card|visa|amex|american express)"
                                   r"[ \t:*-]*)(\d{4})(?!\w|[.,]\d)")

            def replace_card_suffix(match):
                nonlocal total_changes
                label = self.rules["credit_card"].name
                counts[label] = counts.get(label, 0) + 1
                total_changes += 1
                rep = self._get_entity_rep("TARJETA", "credit_card", match[2])
                record_change("credit_card", match[2], rep)
                return match[1] + rep

            body = last_four.sub(replace_card_suffix, body)

        # 15. API Keys, Tokens y UUIDs
        if self.rules.get("api_key_token") and self.rules["api_key_token"].enabled:
            pattern = re.compile(
                r"(?i)\b(?:Bearer\s+[a-zA-Z0-9_\-\.]{15,}|"
                r"(?:api[_\-]?key|access[_\-]?token|secret[_\-]?key|auth[_\-]?token|private[_\-]?key)\s*[:=]\s*['\"]?[a-zA-Z0-9_\-\.]{12,}['\"]?|"
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b"
            )
            matches = pattern.findall(body)
            if matches:
                label = self.rules["api_key_token"].name
                counts[label] = counts.get(label, 0) + len(matches)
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

        detected_names = {_name_key(c.original) for c in changes_log
                          if c.rule_id in {"names_ner", "names_caps", "filiation_names", "parents_names"}}
        path_names = {name for name in detected_names if " " in name or len(name) >= 5}
        detected_names = {name for name in detected_names if " " in name}
        path_name_pattern = re.compile(
            r"(?<!\w)(?:" + "|".join(map(re.escape, sorted(path_names))) + r")(?!\w)"
        ) if path_names else None
        identities = set(known_variants.values())
        short_names = {name.casefold() for name in known_variants if " " not in name}
        name_in_url = re.compile(
            r"(?<!\w)(?:" + "|".join(r" (?:[a-z] )?".join(map(re.escape, name.split()))
                                    for name in sorted(detected_names)) + r")(?!\w)"
        ) if detected_names else None

        def sensitive_url(url):
            if self.rules["account_identifiers"].enabled and _SOCIAL_URL.search(url):
                return True
            if "://" not in url:
                return bool(path_name_pattern and path_name_pattern.search(_name_key(url)))
            return (nombre_regnal_en_url(url, identities, short_names)
                    or bool(name_in_url and name_in_url.search(_name_key(url))))

        def removed_link(original, replacement):
            nonlocal total_changes
            label = "Enlaces con nombres de personas"
            counts[label] = counts.get(label, 0) + 1
            total_changes += 1
            record_change(label, original, replacement)

        replacement = "" if self.mode == "delete" else (self.mask_tag or "[ENLACE_ELIMINADO]")
        final_text = frontmatter + restaurar_urls(body, urls, sensitive_url, replacement, removed_link)

        return SanitizeResult(
            original_text=content,
            cleaned_text=final_text,
            matches_count=counts,
            total_changes=total_changes,
            changes_log=changes_log,
            pseudonym_map=dict(self.pseudonym_map),
            path_name_pattern=path_name_pattern,
        )
