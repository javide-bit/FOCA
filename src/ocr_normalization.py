"""Preparación OCR y validación de menciones para actas en español."""

import json
import os
import re
import sys
import unicodedata
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Iterable


_LETTER = r"[^\W\d_][\u0300-\u036f]*"
_WORD = re.compile(rf"(?:{_LETTER})+(?:[’'\-](?:{_LETTER})+)*")
_HEADING = re.compile(r"^[ \t]*#{1,6}[ \t]+")
_CODE_FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
_TABLE_RULE = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|?\s*$")
_LINE_WRAP = re.compile(rf"((?:{_LETTER})+)[\-\u00ad][ \t]*\r?\n[ \t]*((?:{_LETTER})+)")
_PLACEHOLDER = re.compile(r"\[[A-Z_]+_\d+\]")
_SEGMENT_BREAK = re.compile(r"\r?\n|[«»“”\"]|[.!?]+(?=\s)")
_ACT_TITLE = re.compile(r"\b(?:acta|diligencia)\s+de\s+(?:declaracion|denuncia|comparecencia)\b")
_ACT_QUESTION = re.compile(r"\b[p]?reguntad[oa]\b[\s\S]{0,300}?\bmanifiesta\b")
_TREATMENT = re.compile(
    r"(?:D(?:ña?|ª|º)?\.|D[ªº]|Don|Doña|Doctor(?:a)?|Dr(?:a)?\.|Sr(?:a)?\.|Señor(?:a)?)[ \t]+", re.I
)
_PERSON_BEFORE = re.compile(
    rf"(?:{_TREATMENT.pattern}|\bllamad[oa]\s+|\bacredita\s+ser\s+|\bidentificad[oa]\s+como\s+|\ba\s+)$", re.I
)
_PERSON_AFTER = re.compile(r"^(?:\s*[,;]?\s*(?:con\s+DNI|portador(?:a)?\s+del\s+DNI)\b|\s+le\b)", re.I)
_PARTICLE = frozenset({"de", "del", "la", "las", "los", "el", "da", "das", "dos", "do", "van", "von"})


def _fold(text: str) -> str:
    return "".join(char for char in unicodedata.normalize("NFD", text.casefold())
                   if not unicodedata.combining(char))


def config_path(filename: str) -> Path:
    if directory := os.environ.get("FOCA_CONFIG_DIR"):
        candidate = Path(directory) / filename
        if candidate.is_file():
            return candidate
    if getattr(sys, "frozen", False):
        candidate = Path(sys.executable).parent / "config" / filename
        if candidate.is_file():
            return candidate
    return Path(__file__).with_name("config") / filename


@lru_cache(maxsize=1)
def _config() -> dict:
    return json.loads(config_path("ocr.json").read_text(encoding="utf-8-sig"))


@lru_cache(maxsize=1)
def given_names() -> frozenset[str]:
    return frozenset(_fold(name) for name in _config()["given_names"])


def is_given_name(word: str) -> bool:
    return _fold(word) in given_names()


@dataclass(frozen=True)
class _Affix:
    flag: str
    added: str
    removed: str
    condition: re.Pattern
    prefix: bool

    def stem(self, word: str) -> str:
        if self.prefix and word.startswith(self.added):
            stem = self.removed + word[len(self.added):]
        elif not self.prefix and word.endswith(self.added):
            stem = word.removesuffix(self.added) + self.removed
        else:
            return ""
        return stem if self.condition.search(stem) else ""


def _dictionary_files() -> Iterable[Path]:
    if candidate := os.environ.get("FOCA_SPANISH_DICTIONARY"):
        path = Path(candidate)
        yield path / "es_ES.dic" if path.is_dir() else path
    yield config_path("es_ES.dic")
    for variable in ("ProgramFiles", "ProgramFiles(x86)"):
        if directory := os.environ.get(variable):
            yield Path(directory) / "LibreOffice/share/extensions/dict-es/es_ES.dic"
            yield Path(directory) / "Calibre2/app/resources/dictionaries/es-ES/es-ES.dic"
    yield Path("/usr/share/hunspell/es_ES.dic")
    yield Path("/usr/share/myspell/es_ES.dic")
    yield Path("/usr/share/myspell/dicts/es_ES.dic")


@lru_cache(maxsize=1)
def _lexicon():
    words = frozenset(_fold(word) for word in _config()["lexicon_fallback"])
    dictionary = next((path for path in _dictionary_files() if path.is_file()), None)
    if dictionary is None:
        return words, {}, {}, {}

    aff_file = dictionary.with_suffix(".aff")
    aff_text = aff_file.read_bytes() if aff_file.is_file() else b""
    encoding = re.search(rb"(?m)^SET\s+([^\s]+)", aff_text)
    encoding = encoding[1].decode("ascii") if encoding else "utf-8-sig"
    entries = defaultdict(set)
    for line in dictionary.read_text(encoding=encoding, errors="replace").splitlines():
        entry = line.split("\t", 1)[0].split("/", 1)
        word = entry[0]
        if word and word[0].islower() and word.isalpha():
            entries[_fold(word)].update(entry[1] if len(entry) > 1 else "")

    prefixes, suffixes = defaultdict(list), defaultdict(list)
    for line in aff_text.decode(encoding, errors="replace").splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] not in {"PFX", "SFX"}:
            continue
        kind, flag, removed, added, condition = fields[:5]
        prefix = kind == "PFX"
        added = _fold(added.split("/", 1)[0]).removeprefix("0")
        removed = _fold(removed).removeprefix("0")
        pattern = ("^" + _fold(condition)) if prefix else (_fold(condition) + "$")
        try:
            affix = _Affix(flag, added, removed, re.compile(pattern), prefix)
        except re.error:
            continue
        index = prefixes if prefix else suffixes
        index[added[:1] if prefix else added[-1:]].append(affix)
    return words, dict(entries), dict(prefixes), dict(suffixes)


def spanish_dictionary_available() -> bool:
    return bool(_lexicon()[1])


@lru_cache(maxsize=8192)
def _is_word(word: str) -> bool:
    fallback, entries, prefixes, suffixes = _lexicon()
    if not word:
        return False
    if word in entries or word in fallback:
        return True
    for affix in (*prefixes.get(word[0], ()), *prefixes.get("", ()),
                  *suffixes.get(word[-1], ()), *suffixes.get("", ())):
        if affix.flag in entries.get(affix.stem(word), ()):
            return True
    return False


def is_spanish_word(word: str) -> bool:
    """Consulta local tolerante a tildes, sobre bases y afijos del diccionario."""
    return _is_word(_fold(word))


@dataclass(frozen=True)
class MappedText:
    text: str
    _offsets: tuple[int, ...] | None = None

    def original_span(self, start: int, end: int) -> tuple[int, int]:
        """Lleva un tramo no vacío a sus límites en el texto de entrada."""
        if not 0 <= start < end <= len(self.text):
            raise ValueError("El tramo debe estar dentro del texto y tener contenido")
        if self._offsets is None:
            return start, end
        return self._offsets[start], self._offsets[end - 1] + 1

    def _edit(self, edits: Iterable[tuple[int, int, str]]) -> "MappedText":
        edits = list(edits)
        if not edits:
            return self
        parts, offsets = [], []
        original = self._offsets if self._offsets is not None else range(len(self.text))
        cursor = 0
        for start, end, replacement in edits:
            parts.extend((self.text[cursor:start], replacement))
            offsets.extend(original[cursor:start])
            offsets.extend(original[start + min(index, end - start - 1)] for index in range(len(replacement)))
            cursor = end
        parts.append(self.text[cursor:])
        offsets.extend(original[cursor:])
        return MappedText("".join(parts), tuple(offsets))


def looks_like_ocr_act(text: str) -> bool:
    normalized = _fold(text)
    return bool(_ACT_TITLE.search(normalized) or _ACT_QUESTION.search(normalized))


def _title_key(line: str) -> str:
    return " ".join(_fold(line.strip(" .:-—–#\t\r\n")).split())


_SPACED_LETTERS = re.compile(r"(?<!\w)(?:[^\W\d_][ \t]){3,}[^\W\d_](?!\w)")


def _discard_line(line: str, heading: bool) -> bool:
    content = line.strip(" \t|\r\n")
    if not content or re.fullmatch(r"\d{1,3}", content):
        return True
    # Rótulos espaciados letra a letra (p. ej. "A D V E R T E N C I A S   L E G A L E S :")
    spaced_words = [re.sub(r"[ \t]+", "", m[0]) for m in _SPACED_LETTERS.finditer(content)]
    if any(len(word) >= 4 and is_spanish_word(word) for word in spaced_words):
        return False
    words = _WORD.findall(content)
    alphanumeric_ratio = sum(char.isalnum() for char in content) / len(content)
    if alphanumeric_ratio < 0.5:
        return True
    if any(len(word) >= 4 and is_spanish_word(word) for word in words):
        return False
    if any(_fold(word) in given_names() for word in words):
        return False
    # Una sola palabra puede ser un nombre desconocido o truncado.
    if len(words) == 1 and content == words[0]:
        return False
    if heading and re.fullmatch(r"[({\[][A-ZÁÉÍÓÚÜÑ][a-záéíóúüñ]{1,2}", content):
        return True
    if any(char.isdigit() for char in content):
        return heading and bool(re.search(r"\d[^\W\d_]\d|[^\W\d_]\d{2,}", content))
    return heading and len(words) >= 2 and max(map(len, words)) <= 3


def clean_ocr(text: str) -> MappedText:
    """Limpia estructura inventada por el OCR y conserva los offsets originales."""
    titles = {_title_key(title) for title in _config()["titles"]}
    lines = text.splitlines(keepends=True)
    table_lines = set()
    for index, line in enumerate(lines):
        if _TABLE_RULE.fullmatch(line):
            for step in (-1, 1):
                row = index + step
                while 0 <= row < len(lines) and "|" in lines[row]:
                    table_lines.add(row)
                    row += step
            table_lines.add(index)

    edits, protected, cursor, fence = [], [], 0, ""
    frontmatter = bool(lines and lines[0].strip() == "---" and any(line.strip() == "---" for line in lines[1:]))
    for index, line in enumerate(lines):
        start, cursor = cursor, cursor + len(line)
        if frontmatter:
            frontmatter = index == 0 or line.strip() != "---"
            protected.append((start, cursor))
            continue
        if marker := _CODE_FENCE.match(line):
            fence = "" if fence == marker[1][0] else fence or marker[1][0]
            protected.append((start, cursor))
            continue
        if fence or index in table_lines or line.strip() in {"---", "***", "___"}:
            protected.append((start, cursor))
            continue
        if not line.strip():
            continue
        heading = _HEADING.match(line)
        prefix = heading.end() if heading else 0
        body = line[prefix:]
        if heading and _title_key(body) in titles:
            continue
        if _discard_line(body, bool(heading)):
            edits.append((start, cursor, ""))
            continue
        if heading:
            edits.append((start, start + prefix, ""))
        for pipe in re.finditer(r"(?<!\S)\|+(?=\s|$)", body):
            edits.append((start + prefix + pipe.start(), start + prefix + pipe.end(), ""))

    mapped = MappedText(text)._edit(edits)
    wraps = []
    for match in _LINE_WRAP.finditer(mapped.text):
        start, end = mapped.original_span(*match.span())
        if any(start < boundary_end and end > boundary_start for boundary_start, boundary_end in protected):
            continue
        left, right = match.groups()
        if not right[0].islower() and not (left.isupper() and right.isupper()):
            continue
        if is_spanish_word(left) and is_spanish_word(right):
            continue
        wraps.append((match.end(1), match.start(2), ""))
    return mapped._edit(wraps)


def detection_copy(text: str, known_names: Iterable[str] = ()) -> MappedText:
    """Prepara una copia de lectura para el NER, sin modificar la salida visible."""
    names = given_names() | {_fold(word) for name in known_names for word in _WORD.findall(name)
                             if _fold(word) not in _PARTICLE}
    edits = []
    segment_start = 0
    for boundary in (*_SEGMENT_BREAK.finditer(text), None):
        segment_end = boundary.start() if boundary else len(text)
        segment = text[segment_start:segment_end]
        protected = list(_PLACEHOLDER.finditer(segment))
        tokens = [token for token in _WORD.finditer(segment)
                  if not any(item.start() <= token.start() < item.end() for item in protected)]
        if tokens and sum(token[0].isupper() for token in tokens) / len(tokens) > 0.6:
            for index, token in enumerate(tokens):
                word = token[0]
                replacement = word.capitalize() if index == 0 or _fold(word) in names else word.lower()
                for offset, char in enumerate(word):
                    change = char.upper() if offset == 0 and replacement[0].isupper() else char.lower()
                    if change != char:
                        position = segment_start + token.start() + offset
                        edits.append((position, position + 1, change))
        segment_start = boundary.end() if boundary else len(text)
    return MappedText(text)._edit(edits)


@lru_cache(maxsize=1)
def _person_stop() -> tuple[frozenset[str], frozenset[str], tuple[str, ...]]:
    config = _config()
    return (frozenset(map(_fold, config["person_stop_tokens"])),
            frozenset(map(_fold, config["person_stop_verbs"])),
            tuple(map(_fold, config["person_stop_phrases"])))


def person_span(text: str, start: int, end: int, known_names: Iterable[str] = (), *,
                strong: bool = False) -> tuple[int, int] | None:
    """Recorta fórmulas, puntuación y palabras comunes de una propuesta PERSONA."""
    stop, verbs, phrases = _person_stop()
    segment = text[start:end]
    lead = re.match(r"[\s«“\"'(]+", segment)
    start += lead.end() if lead else 0
    treatment = _TREATMENT.match(text, start, end)
    start = treatment.end() if treatment else start
    candidate = text[start:end]
    known = {_fold(word) for name in known_names for word in _WORD.findall(name)}
    accepted = []
    cursor = 0
    strong_before = bool(strong or treatment or _PERSON_BEFORE.search(text[max(0, start - 80):start]))
    for token in _WORD.finditer(candidate):
        word, key = token[0], _fold(token[0])
        if candidate[cursor:token.start()].strip() or key in stop or (word.isupper() and key in verbs):
            break
        remainder = " ".join(_fold(candidate[token.start():]).split())
        if any(re.match(re.escape(phrase) + r"\b", remainder) for phrase in phrases):
            break
        if key in _PARTICLE and not accepted:
            break
        if key not in _PARTICLE and key not in known and not word[0].isupper() and not strong_before:
            if not _PERSON_AFTER.match(text[start + token.end():]):
                break
        if key not in _PARTICLE and key not in known and is_spanish_word(word):
            strong_after = _PERSON_AFTER.match(text[start + token.end():])
            known_given = key in given_names() and (word[0].isupper() or strong)
            surname = accepted and word[0].isupper() and (not word.isupper() or strong_before)
            if not (known_given or surname or strong_after or (strong_before and word[0].isupper())):
                break
        accepted.append((token.end(), key))
        cursor = token.end()
    while accepted and accepted[-1][1] in _PARTICLE:
        accepted.pop()
    if not accepted or not any(len(key) >= 2 for _, key in accepted):
        return None
    return (start, start + accepted[-1][0])
