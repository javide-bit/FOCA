"""Relaciona nombres regnales y grafías presentadas como equivalentes en el texto."""

import re
import unicodedata


_FAMILY = {
    "mohamed": "muhammad", "mohammed": "muhammad", "muhammad": "muhammad",
    "muhammed": "muhammad", "muḥammad": "muhammad", "hasán": "hasan",
    "hasan": "hasan", "hassan": "hasan", "hassán": "hasan",
}
_GIVEN = "|".join(_FAMILY)
_GAP = r"(?:[ \t-]+|[ \t]*\r?\n[ \t]*)"
_WS = r"(?:[ \t]+|[ \t]*\r?\n[ \t]*)"
_ARABIC_CHAR = r"[\u0600-\u06ff\ufb50-\ufdff\ufe70-\ufeff]"
_TIFINAGH_CHAR = r"[\u2d30-\u2d7f]"
_REGNAL = re.compile(rf"(?<!\w)({_GIVEN}){_GAP}([IVX]{{1,6}})(?!\w)", re.I)
_REGNAL_URL = re.compile(rf"(?<!\w)({_GIVEN})[\s_.-]*([IVX]{{1,6}}|\d{{1,2}})(?:['’]?s)?(?!\w)", re.I)
_SCRIPT_ALIAS = re.compile(
    rf"\ben\s+[áa]rabe\s*:\s*({_ARABIC_CHAR}+(?:{_WS}{_ARABIC_CHAR}+)*)"
    rf"|\ben\s+(?:lenguas\s+)?bereber(?:es)?\s*:\s*({_TIFINAGH_CHAR}+(?:{_WS}{_TIFINAGH_CHAR}+)*)",
    re.I,
)
_FULL_NAME = re.compile(r"\bnombre\s+completo\s+([^(]{8,160}?)\(\s*(?P<language>en\s+[áa]rabe)\b", re.I)
_FILIATION = re.compile(
    rf"(?<!\w)(?:Sidi{_WS})?({_GIVEN}){_WS}ben{_WS}(?:\[?el-?\]?{_WS}|el[- \t]+)({_GIVEN})(?!\w)",
    re.I,
)


def _identity(match):
    return f"{_FAMILY[match[1].casefold()]} {match[2].lower()}"


def _script_key(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).split())


def variantes_regnales(text: str) -> dict[str, str]:
    latin = list(_REGNAL.finditer(text))
    targets = {" ".join(m[0].split()): _identity(m) for m in latin}
    aliases = list(_SCRIPT_ALIAS.finditer(text))
    scripts_by_norm: dict[str, str] = {}
    scripts_raw: dict[str, str] = {}
    primary = None

    # Pasada 1: grafías ancladas inmediatamente después de un nombre regnal "(en árabe: ...)"
    for alias in aliases:
        raw_spelling = " ".join((alias[1] or alias[2]).split())
        norm_spelling = _script_key(raw_spelling)
        previous = next((m for m in reversed(latin) if m.end() < alias.start()), None)
        if previous is not None and len(text[previous.end():alias.start()]) <= 140:
            bridge = text[previous.end():alias.start()]
            if bridge.strip() == "(" or (bridge.lstrip().startswith("(") and _SCRIPT_ALIAS.search(bridge)):
                ident = _identity(previous)
                scripts_by_norm[norm_spelling] = ident
                scripts_raw[raw_spelling] = ident
                if primary is None and previous.start() < 2000:
                    primary = previous

    # Pasada 2: enlaza otras apariciones (p. ej. ficha previa en PDF) cuyo texto comparte la grafía.
    for alias in aliases:
        raw_spelling = " ".join((alias[1] or alias[2]).split())
        norm_spelling = _script_key(raw_spelling)
        if raw_spelling in scripts_raw:
            continue
        identities = {
            value for known, value in scripts_by_norm.items()
            if norm_spelling == known or norm_spelling.startswith(known + " ") or known in norm_spelling
        }
        if len(identities) == 1:
            ident = next(iter(identities))
            scripts_by_norm[norm_spelling] = ident
            scripts_raw[raw_spelling] = ident

    # Una ficha puede repetir la grafía árabe junto al nombre civil completo.
    for full in _FULL_NAME.finditer(text):
        alias = _SCRIPT_ALIAS.match(text, full.start("language"))
        if alias and alias[1]:
            norm_spelling = _script_key(alias[1])
            identity = scripts_by_norm.get(norm_spelling)
            if identity is None:
                matches = {v for k, v in scripts_by_norm.items() if norm_spelling.startswith(k + " ") or k in norm_spelling}
                if len(matches) == 1:
                    identity = next(iter(matches))
            if identity:
                full_name = " ".join(full[1].split())
                if len(full_name) <= 140 and "\n\n" not in full[1]:
                    targets[full_name] = identity
                    prefix = _FILIATION.match(full[1].strip())
                    if prefix:
                        key = (_FAMILY[prefix[1].casefold()], _FAMILY[prefix[2].casefold()])
                        for possible in _FILIATION.finditer(text):
                            if (_FAMILY[possible[1].casefold()], _FAMILY[possible[2].casefold()]) == key:
                                targets[" ".join(possible[0].split())] = identity
    if primary is not None:
        targets[primary[1]] = _identity(primary)
    return targets | scripts_raw


def nombre_regnal_en_url(url: str, identities: set[str], short_names: set[str]) -> bool:
    # Los guiones y subrayados en rutas separan los componentes del nombre.
    url_words = re.sub(r"[+_-]+", " ", url)
    numerals = {"1": "i", "2": "ii", "3": "iii", "4": "iv", "5": "v", "6": "vi"}
    return (any(f"{_FAMILY[m[1].casefold()]} {numerals.get(m[2], m[2].lower())}" in identities
                for m in _REGNAL_URL.finditer(url_words))
            or any(word in short_names for word in re.findall(r"[^\W\d_]+", url_words.casefold())))
