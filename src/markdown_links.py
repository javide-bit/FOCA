"""Mantiene los destinos web fuera de las reglas que examinan el texto visible."""

import re
from urllib.parse import unquote


_URL = re.compile(
    r"(?<=\()(?:h[ \t]*t[ \t]*t[ \t]*p[ \t]*s?\s*:\s*/\s*/[^()\r\n<>]+)(?=\))"
    r"|(?<=\()[^()<>\r\n]+_assets[/\\][^()<>\r\n]+(?=\))"
    r"|(?<=<)https?://[^<>\r\n]+(?=>)|https?://[^\s<>\[\]()]+",
    re.I,
)
# Los caracteres de uso privado no contienen dígitos ni letras que puedan
# disparar una regla de detección. También conservan los saltos de línea.
_TOKEN = re.compile(r"\ue000[\ue100-\ue1ff]+\ue001")
_MARKUP = re.compile(r"\[[A-Z]+(?:_[A-Z]+)*(?:_\d+|_ELIMINAD[OA])\]"
                     r"|<[^<>\r\n]+>|\]\([^()\r\n]*\)|\\(?=[\[\]])|[\[\]*`#]")
_FIELDS = re.compile(
    r"\*\*(?:padre|madre|consorte|heredero|hijos?|nacimiento|fallecimiento|religi[oó]n|"
    r"residencia|reinado|sucesor|predecesor|firma|otros t[ií]tulos)\*\*", re.I
)
_ROLES = re.compile(r"\b(?:[Ee]l|[Ll]a)\s+(?:pr[ií]ncipe|princesa|rey|reina)\s+(?=[A-ZÁÉÍÓÚÜÑ])")
_EMPHASIS = re.compile(r"\*{1,3}")
_INLINE_IMAGE = re.compile(r"!\[(?P<caption>(?:\\.|[^\]\\\r\n])*)\]\((?:[^()\r\n]|\([^()\r\n]*\))*\)")
_REFERENCE_IMAGE = re.compile(r"!\[(?P<caption>[^\]\r\n]+)\](?:\[(?P<ref>[^\]\r\n]*)\])?(?!\()")
_WIKI_IMAGE = re.compile(r"!\[\[[^\r\n]+?\]\]")
_HTML_IMAGE = re.compile(r"<(?:picture|svg|video|object|iframe|audio)\b[^>]*>.*?</(?:picture|svg|video|object|iframe|audio)\s*>"
                         r"|<(?:img|image|source|embed|picture|svg|video|object|iframe|audio)\b[^>]*>", re.I | re.S)


def quitar_adjuntos_visuales(text, on_remove):
    """Retira los adjuntos sin copiar archivos binarios ni cargar URL externas."""
    references = set()

    def strip(match):
        caption = match.groupdict().get("caption") or ""
        if match.re is _REFERENCE_IMAGE:
            references.add(" ".join((match["ref"] or caption).split()).casefold())
        on_remove(match[0], caption)
        return caption

    for pattern in (_WIKI_IMAGE, _INLINE_IMAGE, _REFERENCE_IMAGE, _HTML_IMAGE):
        text = pattern.sub(strip, text)
    if references:
        definitions = re.compile(r"^[ \t]*\[([^\]\r\n]+)\]:[ \t]*[^\r\n]+(?:\r?\n|$)", re.M)
        text = definitions.sub(lambda m: "" if " ".join(m[1].split()).casefold() in references else m[0], text)
    return text


def proteger_urls(text: str) -> tuple[str, dict[str, str]]:
    urls = {}

    def protect(match):
        digits = format(len(urls), "x")
        token = "\ue000" + "".join(chr(0xE100 + int(x, 16)) for x in digits) + "\ue001"
        urls[token] = match[0]
        return token

    return _URL.sub(protect, text), urls


def texto_para_nombres(text: str) -> str:
    """Oculta sintaxis a spaCy conservando índices y límites de línea."""
    text = _TOKEN.sub(lambda m: " " * len(m[0]), text)
    text = _FIELDS.sub(lambda m: ";" + " " * (len(m[0]) - 1), text)
    text = _MARKUP.sub(lambda m: " " * len(m[0]), text)
    return _ROLES.sub(lambda m: ";" + " " * (len(m[0]) - 1), text)


def ajustar_enfasis(text: str, start: int, end: int) -> tuple[int, int]:
    """Quita también un delimitador externo si su pareja cae dentro del nombre."""
    name = text[start:end]
    if "*" not in name:
        return start, end
    marks = _EMPHASIS.findall(name)
    leading = re.search(r"\*{1,3}$", text[max(0, start - 3):start])
    trailing = _EMPHASIS.match(text, end)
    if leading and marks.count(leading[0]) % 2:
        start -= len(leading[0])
        marks.remove(leading[0])
    if trailing and marks.count(trailing[0]) % 2:
        end += len(trailing[0])
    return start, end


def _inicio_etiqueta(text: str, closing: int) -> int:
    depth = 0
    for i in range(closing, text.rfind("\n", 0, closing), -1):
        if text[i] not in "[]" or (i > 0 and text[i - 1] == "\\"):
            continue
        depth += 1 if text[i] == "]" else -1
        if not depth:
            return i
    return -1


def restaurar_urls(text, urls, sensible, replacement, on_remove):
    """Quita solo los destinos sensibles y recupera las demás URL literalmente."""
    for token, original in reversed(urls.items()):
        if token not in text or not sensible(unquote(re.sub(r"\s+", "", original))):
            continue
        pos = text.index(token)
        end = pos + len(token)
        if text[pos - 1:pos] == "<" and text[end:end + 1] == ">":
            pos -= 1
            end += 1
        if pos >= 2 and text[pos - 2:pos] == "](" and text[end:end + 1] == ")":
            start = _inicio_etiqueta(text, pos - 2)
            if start >= 0:
                label = text[start + 1:pos - 2]
                marker = start - 1 if text[start - 1:start] == "!" else start
                text = text[:marker] + label + text[end + 1:]
                on_remove(original, "")
                continue
        text = text[:pos] + replacement + text[end:]
        on_remove(original, replacement)
    return _TOKEN.sub(lambda m: urls.get(m[0], m[0]), text)
