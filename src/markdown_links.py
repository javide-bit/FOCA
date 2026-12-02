"""Mantiene los destinos web fuera de las reglas que examinan el texto visible."""

import re
from urllib.parse import unquote


_HTTP_WRAPPED = r"h[ \t\r\n]*t[ \t\r\n]*t[ \t\r\n]*p[ \t\r\n]*s?[ \t\r\n]*:[ \t\r\n]*/[ \t\r\n]*/"
_URL_LINE = r"[^\s()<>«»“”\"']+(?:[ \t]+[^\s()<>«»“”\"']+)*"
_URL_CONT = r"[^\s()<>«»“”\"']+"
_URL = re.compile(
    # URL entre paréntesis (una línea o partida en varias líneas de PDF/Markdown)
    rf"(?<=\()(?:{_HTTP_WRAPPED}[^()<>«»“”\r\n]+(?:(?:\r?\n[ \t]*|\r?\n\r?\n-[ \t]+)[^()<>«»“”\r\n]+){{0,8}})(?=\))"
    r"|(?<=\()[^()<>\r\n]+_assets[/\\][^()<>\r\n]+(?=\))"
    r"|(?<=<)https?://[^<>\r\n]+(?=>)"
    # URL partida antes de un salto de página o sin paréntesis de cierre inmediato
    rf"|(?<=\(){_HTTP_WRAPPED}{_URL_CONT}(?:[ \t]+(?=[a-z0-9_./#?&=%-]+){_URL_CONT}|\r?\n(?=[a-z0-9_./#?&=%-]*[./#?&=%-]){_URL_CONT}){{0,6}}"
    # URL suelta (puede continuar tras guión o barra en salto de línea; no traga cierre «».,;:)
    rf"|https?://[^\s<>\[\]()«»“”\"']+(?:(?<=[-/])\r?\n[^\s<>\[\]()«»“”\"']+)*",
    re.I,
)
_TRAILING_URL_PUNCT = re.compile(r"[.,;:!?»”\"']+$")
# Los caracteres de uso privado no contienen dígitos ni letras que puedan
# disparar una regla de detección. También conservan los saltos de línea.
_TOKEN = re.compile(r"\ue000[\ue100-\ue1ff]+\ue001")
_HEADING_PREFIX = re.compile(r"(?m)^[ \t]*#{1,6}[ \t]+")
_MARKUP = re.compile(r"\[[A-Z]+(?:_[A-Z]+)*(?:_\d+|_ELIMINAD[OA])\]"
                     r"|<[^<>\r\n]+>|\]\([^()\r\n]*\)|\\(?=[\[\]])|[\[\]*`#]")
_FIELDS = re.compile(
    r"\*\*(?:padre|madre|consorte|heredero|hijos?|nacimiento|fallecimiento|religi[oó]n|"
    r"residencia|reinado|sucesor|predecesor|firma|otros t[ií]tulos)\*\*"
    r"|^[ \t]*(?:padre|madre|consorte|heredero|hijos?|nacimiento|fallecimiento|religi[oó]n|"
    r"residencia|reinado|sucesor|predecesor|otros t[ií]tulos|informaci[oó]n personal|familia|"
    r"casa real|himno real|nacionales|extranjeras|sucesi[oó]n|ancestros|referencias|"
    r"v[eé]ase tambi[eé]n|enlaces externos|salud|controversias|trabajos publicados|"
    r"distinciones honor[ií]ficas|t[ií]tulos y tratamientos|fortuna personal|l[ií]der religioso|"
    r"infancia y estudios|caracter[ií]sticas de su reinado|familia y descendencia|"
    r"apoyo a palestina|prolongadas ausencias|excentricidades de juventud)(?=[ \t]*[:\r\n]|[ \t]+[A-ZÁÉÍÓÚÜÑ])",
    re.I | re.M,
)
_ROLES = re.compile(r"\b(?:[Ee]l|[Ll]a)\s+(?:pr[ií]ncipe|princesa|rey|reina)\s+(?=[A-ZÁÉÍÓÚÜÑ])")
_EMPHASIS = re.compile(r"\*{1,3}")
_INLINE_IMAGE = re.compile(r"!\[(?P<caption>(?:\\.|[^\]\\\r\n])*)\]\((?:[^()\r\n]|\([^()\r\n]*\))*\)")
_REFERENCE_IMAGE = re.compile(r"!\[(?P<caption>[^\]\r\n]+)\](?:\[(?P<ref>[^\]\r\n]*)\])?(?!\()")
_WIKI_IMAGE = re.compile(r"!\[\[[^\r\n]+?\]\]")
_HTML_IMAGE = re.compile(r"<(?:picture|svg|video|object|iframe|audio)\b[^>]*>.*?</(?:picture|svg|video|object|iframe|audio)\s*>"
                         r"|<(?:img|image|source|embed|picture|svg|video|object|iframe|audio)\b[^>]*>", re.I | re.S)
_WRAP_NEWLINE = re.compile(r"\r?\n")
_PATRONYMIC_END = re.compile(r"(?i)\b(?:ben|bin|bint|ould|ou|al-|el-)\s*$")
_LIST_OR_HEADING_START = re.compile(r"^[ \t]*(?:;|[-*•●>|]|#{1,6}[ \t]|\d{1,3}\.[ \t])")
_ALL_CAPS_LINE = re.compile(r"^[^a-záéíóúüñ]*[A-ZÁÉÍÓÚÜÑ]{3,}[^a-záéíóúüñ]*$")
_URL_PROSE_STOP = re.compile(r"\b(?:Consultado el|Archivado desde|Sucesi[oó]n|Referencias|V[eé]ase tambi[eé]n)\b")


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
        raw = match[0]
        # Si un paréntesis sin cerrar arrastró texto de otra sección/página, no lo tragamos entero.
        if "\n" in raw and _URL_PROSE_STOP.search(raw):
            cut = _URL_PROSE_STOP.search(raw).start()
            head = raw[:cut].rstrip(" \t\r\n")
            tail = raw[len(head):]
            if not head:
                return raw
            digits = format(len(urls), "x")
            token = "\ue000" + "".join(chr(0xE100 + int(x, 16)) for x in digits) + "\ue001"
            urls[token] = head
            return token + tail
        trailing = ""
        # En URLs sueltas (no delimitadas por (...) o <...>), conserva puntuación final.
        in_parens = match.start() > 0 and text[match.start() - 1] == "(" and text[match.end():match.end() + 1] == ")"
        in_angles = match.start() > 0 and text[match.start() - 1] == "<" and text[match.end():match.end() + 1] == ">"
        if not in_parens and not in_angles:
            punct = _TRAILING_URL_PUNCT.search(raw)
            if punct:
                trailing = punct[0]
                raw = raw[:punct.start()]
        digits = format(len(urls), "x")
        token = "\ue000" + "".join(chr(0xE100 + int(x, 16)) for x in digits) + "\ue001"
        urls[token] = raw
        return token + trailing

    return _URL.sub(protect, text), urls


def _unir_cortes_de_linea(text: str) -> str:
    """Convierte saltos de línea simples intra-párrafo en espacios conservando offsets 1 a 1."""
    lines = text.splitlines(keepends=True)
    if len(lines) < 2:
        return text
    out = []
    for idx, line in enumerate(lines):
        if idx + 1 >= len(lines):
            out.append(line)
            continue
        ending = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
        body = line[:-len(ending)] if ending else line
        stripped = body.strip()
        next_line = lines[idx + 1]
        next_stripped = next_line.strip()
        join = (
            bool(ending)
            and bool(stripped)
            and bool(next_stripped)
            and not _ALL_CAPS_LINE.match(stripped)
            and not _ALL_CAPS_LINE.match(next_stripped)
            and not _LIST_OR_HEADING_START.match(next_line)
            and not stripped.endswith((".", "!", "?", ":", ";", "—", "–", ")"))
            and (len(stripped) >= 35 or bool(_PATRONYMIC_END.search(stripped)))
        )
        if join:
            out.append(body + " " * len(ending))
        elif ending and _ALL_CAPS_LINE.match(stripped) and stripped[-1] not in ".;:!?":
            # Un titular todo en mayúsculas seguido de párrafo actúa como frontera de oración.
            out.append(body + ";" + " " * (len(ending) - 1))
        else:
            out.append(line)
    return "".join(out)


def texto_para_nombres(text: str) -> str:
    """Oculta sintaxis a spaCy conservando índices exactos y separando encabezados/campos."""
    text = _TOKEN.sub(lambda m: " " * len(m[0]), text)
    text = _HEADING_PREFIX.sub(lambda m: ";" + " " * (len(m[0]) - 1), text)
    text = _FIELDS.sub(lambda m: ";" + " " * (len(m[0]) - 1), text)
    text = _MARKUP.sub(lambda m: " " * len(m[0]), text)
    text = _ROLES.sub(lambda m: ";" + " " * (len(m[0]) - 1), text)
    return _unir_cortes_de_linea(text)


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
