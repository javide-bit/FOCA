"""Detectores por contexto para actas, con offsets sobre el texto recibido."""

import re
import unicodedata
from bisect import bisect_left
from dataclasses import dataclass
from typing import Iterator


@dataclass(frozen=True)
class PoliceSpan:
    start: int
    end: int
    category: str
    rule_id: str
    identity: str
    replace: bool = True


_ACCENTS = str.maketrans("áéíóúüàèìòù", "aeiouuaeiou")
_OCR_DIGITS = str.maketrans("OoIl", "0011")
_DIGIT = r"[0-9OoIl]"
_SEP = r"(?:[ \t]*[.\-][ \t]*|[ \t]*)"
_NUMBER_MARK = r"(?:n[ \t]*\.?[ \t]*[º°o0²2?]\.?(?=[ \t:*]|[0-9])|n[úu]m(?:ero)?\.?\b)"
_FIELD_SEPARATOR = rf"[ \t:*]*(?:{_NUMBER_MARK}[ \t:*]*)?"
_DOC_NUMBER = rf"(?:{_DIGIT}(?:{_SEP}{_DIGIT}){{7}}|[XYZxyz](?:{_SEP}{_DIGIT}){{7}})"
_DOC_LETTER = r"(?:[ \t]*[.\-][ \t]*[A-Za-z]|[ \t]+[A-Za-z]|[A-Za-z])"
_DNI_LABEL = re.compile(
    rf"(?i:\b(?:D\.?[ \t]*N\.?[ \t]*I|N\.?[ \t]*I\.?[ \t]*E)\b\.?{_FIELD_SEPARATOR})"
    rf"(?P<value>{_DOC_NUMBER}(?P<letter>{_DOC_LETTER})?)(?!\w)"
)
_DNI_BARE = re.compile(
    rf"(?<!\w)(?P<value>{_DOC_NUMBER}(?P<letter>{_DOC_LETTER}))(?!\w)"
)
_DOC_AFTER = re.compile(r"[ \t]+\w")
_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"
_NIE_PREFIX_TO_DIGIT = str.maketrans("XYZ", "012")
_PHONE = re.compile(
    rf"(?<![\w+])(?P<value>(?:\+{_SEP}3{_SEP}4{_SEP})?[6789](?:{_SEP}{_DIGIT}){{8}})(?!\w)"
)
_PHONE_LABEL = re.compile(r"(?i)\b(?:tel[eé]fonos?|tlf[s.]?|m[oó]vil(?:es)?|tfno[s.]?)[ \t:*=-]*$")
_CARNE = re.compile(
    rf"(?i:\b(?:carn[eé](?:[ \t]+profesional)?|Instructor|Secretario|Agente|"
    rf"T\.?[ \t]*I\.?[ \t]*P\.?|C\.[ \t]*P(?:\.|\b)){_FIELD_SEPARATOR})"
    rf"(?P<value>{_DIGIT}(?:{_SEP}{_DIGIT}){{4,5}})(?!\w)"
)
_ATESTADO = re.compile(
    rf"(?i:\bAtestado\b{_FIELD_SEPARATOR})(?P<value>{_DIGIT}(?:{_SEP}{_DIGIT}){{2,5}}"
    rf"[ \t]*/[ \t]*{_DIGIT}{_SEP}{_DIGIT})(?!\w)"
)

_ORG_TRIGGER = re.compile(
    r"(?i)\b(?:cl[ií]nica|grupo|hospital|centro|policl[ií]nica|instituto|fundaci[oó]n|laboratorio)[ \t]+"
)
_NAME_TOKEN = re.compile(r"[A-ZÁÉÍÓÚÜÑ][^\W\d_]*(?:[-’'][^\W\d_]+)*\b")
_NAME_BRIDGE = re.compile(r"(?i)(?:[ \t]+(?:de|del|la|las|los|el|y)\b)+")
_LEADING_BRIDGE = re.compile(r"(?i)(?:(?:de|del|la|las|los|el)[ \t]+)+")
_ORG_PREPOSITION = re.compile(r"(?i)(?:de|del)[ \t]+")
_SPACE = re.compile(r"[ \t]+")
_WRAP_RE = re.compile(r"[ \t]*(?:\r?\n[ \t]*|[ \t]+)")
_WRAP = r"(?:[ \t]+|[ \t]*\r?\n[ \t]*)"
_ORG_END_WORDS = frozenset({
    "a", "al", "anade", "ante", "bajo", "como", "con", "conste", "contra", "declara", "del", "desde", "dijo",
    "el", "ella", "ellos", "en", "es", "esta", "estaba", "fue", "ha", "hace", "hacia", "hasta", "indica", "la",
    "las", "le", "les", "lo", "los", "manifiesta", "manifiestan", "mas", "mediante", "me", "ni", "no", "o", "para",
    "pero", "por", "preguntada", "preguntado", "que", "ratifica", "se", "segun", "sin", "sobre", "su", "sus", "y",
    "aclara", "certifico", "atestado", "dependencia", "instructor", "secretario", "telefono", "domicilio",
})
_INSTITUTIONAL_ORGS = frozenset({"policia judicial"})

_ADDRESS_TRIGGER = re.compile(r"(?i)\b(?P<field>(?:con[ \t]+)?domicilio|domiciliad[oa]|reside|vive)[ \t]+en[ \t]+")
_STREET = re.compile(
    r"(?i)(?<!\w)(?:calle\b|c/|avda\.|avenida\b|plaza\b|pza\.|paseo\b|camino\b|carretera\b|ctra\.|"
    r"ronda\b|traves[ií]a\b|glorieta\b|urbanizaci[oó]n\b|barrio\b|pol[ií]gono\b)"
)
_ADDRESS_GAP = rf"(?:[ \t]*,{_WRAP}|{_WRAP})"
_STREET_NUMBER = re.compile(
    rf"(?i){_ADDRESS_GAP}(?:{_NUMBER_MARK}{_WRAP})?(?:s/[ \t]*n|\d{{1,5}}(?:[ \t]*(?:bis|ter)|[A-Z])?)(?!\w)"
)
_UNIT = r"(?:(?:[Pp]\d{1,3}|\d{1,5}(?:\.?[º°ª])?)(?:[ \t]*[A-Z](?!\w))?|[A-Z](?!\w))"
_STREET_UNIT = re.compile(
    rf"(?i)(?:{_ADDRESS_GAP}(?:portal|escalera|piso|planta|puerta|bloque|c[oó]digo[ \t]+postal|"
    rf"pta\.?|esc\.?|c\.[ \t]*p\.?){_WRAP}{_UNIT}(?!\w)|"
    rf"[ \t]*,{_WRAP}(?:[Pp]\d{{1,3}}(?:[ \t]*[A-Z](?!\w))?|\d{{1,3}}(?:\.?[º°ª])?(?:[ \t]*[A-Z](?!\w))?|bajo|entresuelo)"
    rf"(?=[ \t]*(?:[,.;!?]|\r?$)))"
)
_ADDR_NOISE = re.compile(r"(?i)\b(?:n[úu]mero|n[úu]m\.?|n[ \t]*\.?[ \t]*[º°o²2?]\.?|piso|planta)\b")
_ACCENT_MAP = {
    "a": "[aáà]", "e": "[eéè]", "i": "[iíï]", "o": "[oóò]", "u": "[uúü]",
}
_ADDRESS_END = re.compile(
    r"(?i)\r?\n[ \t]*\r?\n|\r?\n[ \t]*(?:[-–—]{2,}|#{1,6}[ \t])|[|;!?«»“”\"]|"
    r"\.(?=\s|$)|(?:,[ \t\r\n]*)?\b(?:(?:(?:y|con)[ \t]+)?(?:tel[eé]fonos?|m[oó]vil|tlf)\b|"
    r"con[ \t]+(?:DNI|NIE)\b|nacid[oa]\b|hij[oa]\b|(?:manifiesta(?:n)?|preguntad[oa]|ratifica|certifico)\b)"
)
_ADDRESS_ABBREVIATION = re.compile(r"(?i)(?:\b(?:n|n[úu]m|avda|ctra|pza|pta|esc|blq|cp)|\bc\.p)$")
_OCR_ADDRESS_MARK = re.compile(r"(?i)\bn[ \t]*\.[ \t]*$")
_ADDRESS_DIGITS = re.compile(r"[ \t]*\d")
_ADDRESS_COMPONENT = re.compile(
    r"(?i)\b(?:portal|escalera|piso|planta|puerta|bloque|bajo|entresuelo|c[oó]digo[ \t]+postal|"
    r"n[úu]mero|n[ \t]*\.?[ \t]*[º°o²2?])\b|(?<!\w)\d"
)
_MUNICIPALITY = re.compile(r",[ \t\r\n]*(?i:de)[ \t]+")
_MUNICIPALITY_END = re.compile(r"(?i)(?:[ \t\r\n]*[,.;|!?]|\s*$|[ \t]+(?:y|con|manifiesta|preguntad[oa])\b)")


def _key(value: str) -> str:
    plain = unicodedata.normalize("NFC", value.casefold()).translate(_ACCENTS)
    return " ".join(plain.split())


def organization_identity(value: str) -> str:
    value = value.strip()
    trigger = _ORG_TRIGGER.match(value)
    name = value[trigger.end():] if trigger else value
    leading = _ORG_PREPOSITION.match(name)
    return _key(name[leading.end():] if leading else name)


def _address_identity(value: str) -> str:
    norm = _ADDR_NOISE.sub(" ", _key(value))
    norm = re.sub(r"[,.;:]+", " ", norm)
    return " ".join(norm.split())


def street_base(address: str) -> str | None:
    """Extrae el nombre de vía ('Calle De Fraga') de una dirección completa."""
    street = _STREET.match(address.strip())
    if not street:
        return None
    text = address.strip()
    gap = _WRAP_RE.match(text, street.end())
    if not gap:
        return None
    name_start = gap.end()
    leading = _LEADING_BRIDGE.match(text, name_start)
    if leading:
        name_start = leading.end()
    name_end = _proper_name_end(text, name_start, 6, allow_wrap=True)
    if name_end <= name_start:
        return None
    return " ".join(text[:name_end].split())


def find_known_streets(text: str, street_identities: dict[str, str]) -> Iterator[PoliceSpan]:
    """Localiza menciones de vías ya detectadas en domicilios (p. ej. 'en Calle De Fraga')."""
    if not street_identities:
        return
    ordered = sorted(street_identities.items(), key=lambda item: (-len(item[0]), item[0]))
    alts = []
    lookup = {}
    for street_key, identity in ordered:
        words = street_key.split()
        if len(words) < 2:
            continue
        parts = ["".join(_ACCENT_MAP.get(ch, re.escape(ch)) for ch in word) for word in words]
        alts.append(_WRAP.join(parts))
        lookup[street_key] = identity
    if not alts:
        return
    pattern = re.compile(r"(?<!\w)(?:" + "|".join(alts) + r")(?!\w)", re.IGNORECASE)
    for match in pattern.finditer(text):
        found_key = _key(match[0])
        identity = lookup.get(found_key)
        if identity is not None:
            yield PoliceSpan(match.start(), match.end(), "DOMICILIO", "addresses", identity)


def _proper_name_end(text: str, start: int, max_words: int, *, stop_at_org: bool = False,
                     allow_wrap: bool = False) -> int:
    end = start
    index = start
    gap_re = _WRAP_RE if allow_wrap else _SPACE
    for _ in range(max_words):
        if stop_at_org and start != index and _ORG_TRIGGER.match(text, index):
            break
        token = _NAME_TOKEN.match(text, index)
        if not token or _key(token[0]) in _ORG_END_WORDS:
            break
        end = token.end()
        bridge = _NAME_BRIDGE.match(text, end)
        if bridge:
            index = bridge.end()
        else:
            index = end
        gap = gap_re.match(text, index)
        if not gap:
            break
        index = gap.end()
    return end


def find_organizations(text: str, *, replace: bool = True) -> Iterator[PoliceSpan]:
    """Reconoce el nombre junto a su designación, sin alterar sus offsets."""
    previous_end = 0
    for trigger in _ORG_TRIGGER.finditer(text):
        if trigger.start() < previous_end:
            continue
        name_start = trigger.end()
        leading = _LEADING_BRIDGE.match(text, name_start)
        if leading:
            name_start = leading.end()
        end = _proper_name_end(text, name_start, 8, stop_at_org=True)
        if end == name_start:
            continue
        identity = organization_identity(text[trigger.start():end])
        previous_end = end
        institutional = any(identity == name or identity.startswith(name + " ") for name in _INSTITUTIONAL_ORGS)
        yield PoliceSpan(trigger.start(), end, "ORG", "organizations", identity, replace and not institutional)


def _number_spans(text: str, pattern: re.Pattern, category: str, rule_id: str, *,
                  min_digits: int, replace: bool = True) -> Iterator[PoliceSpan]:
    for match in pattern.finditer(text):
        start, end = match.span("value")
        letter = match["letter"] if category == "DNI" else None
        if letter and letter[0].isspace() and letter.strip().casefold() in {"y", "o", "e", "u", "a"}:
            if _DOC_AFTER.match(text, end):
                number = re.sub(r"[ .\t-]+", "", text[start:match.start("letter")]).translate(_OCR_DIGITS).upper()
                number = number[0].translate(_NIE_PREFIX_TO_DIGIT) + number[1:]
                if _DNI_LETTERS[int(number) % 23] != letter.strip().upper():
                    if pattern is _DNI_BARE:
                        continue
                    end = match.start("letter")
                    letter = None
        value = text[start:end]
        required_digits = min_digits
        if category == "TELEFONO" and _PHONE_LABEL.search(text[max(0, match.start() - 32):match.start()]):
            required_digits = 3
        if sum(char.isdecimal() for char in value) < required_digits:
            continue
        number = text[start:match.start("letter")] if letter else value
        identity = re.sub(r"[ .\t-]+", "", number).translate(_OCR_DIGITS).upper()
        if category == "TELEFONO":
            identity = identity.removeprefix("+34")
        yield PoliceSpan(start, end, category, rule_id, identity, replace)


def _find_addresses(text: str, geo_pattern: re.Pattern | None, geo: bool) -> Iterator[PoliceSpan]:
    for trigger in _ADDRESS_TRIGGER.finditer(text):
        start = trigger.end()
        end = len(text)
        for delimiter in _ADDRESS_END.finditer(text, start):
            before = text[max(start, delimiter.start() - 12):delimiter.start()]
            if delimiter[0] == "." and _ADDRESS_ABBREVIATION.search(before):
                continue
            if delimiter[0] == "?" and _OCR_ADDRESS_MARK.search(before) and _ADDRESS_DIGITS.match(text, delimiter.end()):
                continue
            end = delimiter.start()
            break

        # Conserva el municipio como campo independiente de los datos de la vía.
        for boundary in _MUNICIPALITY.finditer(text, start, end):
            name_start = boundary.end()
            known = geo_pattern.match(text, name_start, end) if geo_pattern else None
            prefix = text[start:boundary.start()]
            if not (known or _STREET.match(prefix) or _ADDRESS_COMPONENT.search(prefix)):
                continue
            leading = _LEADING_BRIDGE.match(text, name_start, end)
            name_end = known.end() if known else _proper_name_end(text, leading.end() if leading else name_start, 5)
            if name_end > name_start and (name_end == end or _MUNICIPALITY_END.match(text, name_end)):
                end = boundary.start()
                zone = text[name_start:name_end]
                yield PoliceSpan(name_start, name_end, "ZONA", "geo_zones", _key(zone.replace("-", " ")), geo)
                break

        address = text[start:end].rstrip(" \t\r\n,.")
        if len(address) < 3 or (geo_pattern and geo_pattern.fullmatch(address)):
            continue
        concrete = _STREET.match(address) or _ADDRESS_COMPONENT.search(address)
        explicit = _key(trigger["field"]) not in {"vive", "reside"}
        if (concrete or explicit) and not address.startswith("["):
            yield PoliceSpan(start, start + len(address), "DOMICILIO", "addresses", _address_identity(address))


def _find_numbered_streets(text: str) -> Iterator[PoliceSpan]:
    """Reconoce direcciones en el relato cuando hay una vía y un número."""
    for street in _STREET.finditer(text):
        gap = _WRAP_RE.match(text, street.end())
        if not gap:
            continue
        name_start = gap.end()
        leading = _LEADING_BRIDGE.match(text, name_start)
        if leading:
            name_start = leading.end()
        name_end = _proper_name_end(text, name_start, 6, allow_wrap=True)
        number = _STREET_NUMBER.match(text, name_end) if name_end > name_start else None
        if not number:
            continue
        end = number.end()
        while unit := _STREET_UNIT.match(text, end):
            end = unit.end()
        yield PoliceSpan(street.start(), end, "DOMICILIO", "addresses", _address_identity(text[street.start():end]))


def detect_police_spans(text: str, *, orgs: str = "anonimizar", atestado: bool = False,
                        carnes: bool = True, addresses: bool = True, dni: bool = True,
                        phones: bool = True, geo_pattern: re.Pattern | None = None,
                        geo: bool = True) -> list[PoliceSpan]:
    """Devuelve spans disjuntos, con las organizaciones y campos conservados reservados."""
    if orgs not in {"anonimizar", "conservar"}:
        raise ValueError(f"Política de organizaciones desconocida: {orgs}")

    candidates = list(_number_spans(text, _ATESTADO, "ATESTADO", "atestado", min_digits=3, replace=atestado))
    if addresses:
        addr_spans = list(_find_addresses(text, geo_pattern, geo))
        addr_spans.extend(_find_numbered_streets(text))
        candidates.extend(addr_spans)
        street_owners: dict[str, set[str]] = {}
        for span in addr_spans:
            if span.category == "DOMICILIO":
                base = street_base(text[span.start:span.end])
                if base:
                    street_owners.setdefault(_key(base), set()).add(span.identity)
        street_identities = {
            base_key: next(iter(ids)) if len(ids) == 1 else base_key
            for base_key, ids in street_owners.items()
        }
        candidates.extend(find_known_streets(text, street_identities))
    candidates.extend(_number_spans(text, _CARNE, "CARNE", "carne", min_digits=3, replace=carnes))
    candidates.extend(find_organizations(text, replace=orgs == "anonimizar"))
    if dni:
        candidates.extend(_number_spans(text, _DNI_LABEL, "DNI", "dni_nie_cif", min_digits=3))
        candidates.extend(_number_spans(text, _DNI_BARE, "DNI", "dni_nie_cif", min_digits=6))
    if phones:
        candidates.extend(_number_spans(text, _PHONE, "TELEFONO", "phone", min_digits=6))

    priority = {"ATESTADO": 0, "DOMICILIO": 1, "CARNE": 2, "ORG": 3, "DNI": 4, "TELEFONO": 5, "ZONA": 6}
    starts: list[int] = []
    selected: list[PoliceSpan] = []
    for span in sorted(candidates, key=lambda span: (priority[span.category], span.start - span.end, span.start)):
        insertion = bisect_left(starts, span.start)
        if insertion > 0 and selected[insertion - 1].end > span.start:
            continue
        if insertion < len(starts) and starts[insertion] < span.end:
            continue
        starts.insert(insertion, span.start)
        selected.insert(insertion, span)
    return selected
