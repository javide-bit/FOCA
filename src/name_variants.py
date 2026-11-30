"""Relaciona nombres regnales y grafías presentadas como equivalentes en el texto."""

import re


_FAMILY = {
    "mohamed": "muhammad", "mohammed": "muhammad", "muhammad": "muhammad",
    "muhammed": "muhammad", "muḥammad": "muhammad", "hasán": "hasan",
    "hasan": "hasan", "hassan": "hasan", "hassán": "hasan",
}
_GIVEN = "|".join(_FAMILY)
_REGNAL = re.compile(rf"(?<!\w)({_GIVEN})[ \t-]+([IVX]{{1,6}})(?!\w)", re.I)
_REGNAL_URL = re.compile(rf"(?<!\w)({_GIVEN})[\s_.-]*([IVX]{{1,6}}|\d{{1,2}})(?:['’]?s)?(?!\w)", re.I)
_SCRIPT_ALIAS = re.compile(
    r"\ben\s+[áa]rabe\s*:\s*([\u0620-\u065f]+(?:[ \t]+[\u0620-\u065f]+)*)"
    r"|\ben\s+(?:lenguas\s+)?bereber(?:es)?\s*:\s*([\u2d30-\u2d7f]+(?:[ \t]+[\u2d30-\u2d7f]+)*)",
    re.I,
)
_FULL_NAME = re.compile(r"\bnombre\s+completo\s+([^\n(]{8,150})\(\s*(?P<language>en\s+[áa]rabe)\b", re.I)
_FILIATION = re.compile(rf"(?<!\w)(?:Sidi[ \t]+)?({_GIVEN})[ \t]+ben[ \t]+el[- \t]+({_GIVEN})(?!\w)", re.I)


def _identity(match):
    return f"{_FAMILY[match[1].casefold()]} {match[2].lower()}"


def variantes_regnales(text: str) -> dict[str, str]:
    latin = list(_REGNAL.finditer(text))
    targets = {" ".join(m[0].split()): _identity(m) for m in latin}
    scripts = {}
    primary = None
    for alias in _SCRIPT_ALIAS.finditer(text):
        spelling = " ".join((alias[1] or alias[2]).split())
        identities = {value for known, value in scripts.items()
                      if spelling == known or spelling.startswith(known + " ")}
        if not identities:
            previous = next((m for m in reversed(latin) if m.end() < alias.start()), None)
            if previous is not None and len(text[previous.end():alias.start()]) <= 100:
                bridge = text[previous.end():alias.start()]
                if bridge.strip() == "(" or (bridge.lstrip().startswith("(") and _SCRIPT_ALIAS.search(bridge)):
                    identities.add(_identity(previous))
                    if primary is None and previous.start() < 500:
                        primary = previous
        if len(identities) == 1:
            scripts[spelling] = next(iter(identities))

    # Una ficha puede repetir la grafía árabe junto al nombre civil completo.
    for full in _FULL_NAME.finditer(text):
        alias = _SCRIPT_ALIAS.match(text, full.start("language"))
        if alias and alias[1]:
            identity = scripts.get(" ".join(alias[1].split()))
            if identity:
                targets[" ".join(full[1].split())] = identity
                prefix = _FILIATION.match(full[1].strip())
                if prefix:
                    key = (_FAMILY[prefix[1].casefold()], _FAMILY[prefix[2].casefold()])
                    for possible in _FILIATION.finditer(text):
                        if (_FAMILY[possible[1].casefold()], _FAMILY[possible[2].casefold()]) == key:
                            targets[" ".join(possible[0].split())] = identity
    if primary is not None:
        targets[primary[1]] = _identity(primary)
    return targets | scripts


def nombre_regnal_en_url(url: str, identities: set[str], short_names: set[str]) -> bool:
    # Los guiones y subrayados en rutas separan los componentes del nombre.
    url_words = re.sub(r"[+_-]+", " ", url)
    numerals = {"1": "i", "2": "ii", "3": "iii", "4": "iv", "5": "v", "6": "vi"}
    return (any(f"{_FAMILY[m[1].casefold()]} {numerals.get(m[2], m[2].lower())}" in identities
                for m in _REGNAL_URL.finditer(url_words))
            or any(word in short_names for word in re.findall(r"[^\W\d_]+", url_words.casefold())))
