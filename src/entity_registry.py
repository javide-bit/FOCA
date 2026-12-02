"""Identidades y variantes de un lote de documentos."""

import json
import re
import tempfile
import unicodedata
from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from ocr_normalization import config_path


_WORD = re.compile(r"[^\W_]+")
_LETTERS = re.compile(r"[^\W\d_]+")
_TREATMENT = re.compile(
    r"^(?:(?:d(?:ña|ª)?|sr(?:a|ª)?|dr(?:a|ª)?)\.[ \t]*|"
    r"(?:don|doña|señor(?:a)?|doctor(?:a)?|dña|sr[ªa]|dr[ªa])[ \t]+)+",
    re.IGNORECASE,
)
_ORG_TRIGGER = re.compile(
    r"^(?:clinica|grupo|hospital|centro|policlinica|instituto|fundacion|laboratorio)\s+"
)
_SURNAME_PARTICLES = {"de", "del", "el", "la", "las", "los", "y"}
_STOP_SINGLE_ALIASES = frozenset({
    "a", "al", "ante", "bajo", "como", "con", "contra", "de", "del", "desde", "e", "el", "ella",
    "ellas", "ellos", "en", "entre", "es", "esa", "ese", "eso", "esta", "este", "esto", "fue",
    "ha", "hacia", "han", "hasta", "hay", "la", "las", "le", "les", "lo", "los", "mas", "me",
    "mi", "mis", "muy", "ni", "no", "nos", "o", "os", "otra", "otro", "para", "pero", "por",
    "que", "se", "segun", "si", "sin", "sobre", "son", "su", "sus", "te", "tras", "tu", "tus",
    "u", "un", "una", "unas", "uno", "unos", "ya", "yo", "y",
})
_PLACEHOLDER = re.compile(r"\[(?:[A-Z_]+_(?:\d+|ELIMINAD[OA])|REDACTADO|DATO_PERSONALIZADO)\]")
_BEFORE_PERSON = re.compile(r"\b(?:a|de|con)[ \t]+[«“\"']?$", re.IGNORECASE)
_AFTER_PERSON = re.compile(r"^[»”\"']?[ \t]+le\b", re.IGNORECASE)
_KIND_PRIORITY = {"ORG": 0, "PERSONA": 1}
_NAME_SPACING = r"(?:[ \t]+|[ \t]*\r?\n[ \t]*)"


def _fold(value: str) -> str:
    # La eñe sigue siendo una letra distinta al quitar los acentos.
    if value.isascii():
        return value.lower()
    casefolded = unicodedata.normalize("NFC", value.casefold())
    return "".join(
        character
        for letter in casefolded
        for character in (letter if letter == "ñ" else unicodedata.normalize("NFD", letter))
        if not unicodedata.combining(character)
    )


def _without_treatment(value: str) -> str:
    return _TREATMENT.sub("", value.strip())


def canonical_key(value: str) -> str:
    return " ".join(_WORD.findall(_fold(_without_treatment(value))))


def _fold_with_offsets(value: str) -> tuple[str, list[int], list[int]]:
    folded, starts, ends = [], [], []
    start = 0
    while start < len(value):
        end = start + 1
        while end < len(value) and unicodedata.combining(value[end]):
            end += 1
        piece = _fold(value[start:end])
        folded.append(piece)
        starts.extend([start] * len(piece))
        ends.extend([end] * len(piece))
        start = end
    return "".join(folded), starts, ends


@lru_cache(maxsize=4)
def _default_hypocoristics(path: Path) -> dict[str, list[str]]:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _name_parts(value: str) -> tuple[str, tuple[str, ...]]:
    given, *tail = value.split()
    return given, tuple(word for word in tail if word not in _SURNAME_PARTICLES)


def _compatible_families(left: tuple[str, ...], right: tuple[str, ...]) -> bool:
    return (left[:len(right)] == right or right[:len(left)] == left
            or (len(left) == 1 and left[0] in right)
            or (len(right) == 1 and right[0] in left))


def _exact_alias(value: str) -> str:
    return " ".join(_fold(_without_treatment(value)).split())


def _given_forms(spelling: str, forms: set[str]) -> set[str]:
    words = list(_WORD.finditer(spelling))
    family = next((word for word in words[1:] if word[0] not in _SURNAME_PARTICLES), None)
    if family is None:
        return forms
    tails = {spelling[words[0].end():], spelling[words[0].end():family.end()]}
    return forms | {form + tail for form in forms for tail in tails}


@dataclass
class Entity:
    kind: str
    key: str
    ambiguous: bool = False
    variants: set[str] = field(default_factory=set)
    placeholder: str | None = None
    _aliases: set[str] = field(default_factory=set, repr=False)
    _names: set[tuple[str, tuple[str, ...]]] = field(default_factory=set, repr=False)


@dataclass(frozen=True)
class EntityMatch:
    start: int
    end: int
    entity: Entity
    surface: str
    reason: str = ""


class EntityRegistry:
    def __init__(self, hypocoristics: dict[str, list[str]] | None = None):
        groups = _default_hypocoristics(config_path("hipocoristicos.json")) if hypocoristics is None else hypocoristics
        self._nicknames = {
            canonical_key(name): {canonical_key(variant) for variant in variants}
            for name, variants in groups.items()
        }
        self._given_names = defaultdict(set)
        for name, variants in self._nicknames.items():
            self._given_names[name].add(name)
            for variant in variants:
                self._given_names[variant].add(name)
        self._entities: dict[tuple[str, str], Entity] = {}
        self._owners: dict[str, set[tuple[str, str]]] = defaultdict(set)

    def _given(self, value: str) -> set[str]:
        return self._given_names.get(value, {value})

    def _owners_of(self, aliases: set[str], kind: str) -> set[tuple[str, str]]:
        return {
            owner for alias in aliases for owner in self._owners.get(alias, ())
            if owner[0] == kind
        }

    def _person_candidates(self, key: str, aliases: set[str]) -> set[tuple[str, str]]:
        given, family = _name_parts(key)
        candidates = set()
        for identity, entity in self._entities.items():
            if entity.kind != "PERSONA" or entity.ambiguous:
                continue
            # Un nombre completo aporta más evidencia que un alias de una sola palabra.
            if any(
                self._given(given) & self._given(other_given)
                and _compatible_families(family, other_family)
                for other_given, other_family in entity._names
            ):
                candidates.add(identity)
            elif not family and any(given in other_family for _, other_family in entity._names):
                candidates.add(identity)
        return candidates | self._owners_of(aliases, "PERSONA")

    def register(self, kind: str, surface: str, *, alias_of: str | None = None) -> Entity:
        key = canonical_key(surface)
        if not key:
            raise ValueError("La entidad debe contener un nombre o identificador.")
        identity = (kind, key)
        spelling = _exact_alias(surface)
        aliases = {spelling}
        if kind == "ORG":
            aliases.add(_ORG_TRIGGER.sub("", key))

        if alias_of is not None:
            entity = self._entities[kind, alias_of]
        elif identity in self._entities and (" " in key or self._entities[identity].ambiguous):
            entity = self._entities[identity]
        else:
            if kind == "PERSONA":
                candidates = self._person_candidates(key, aliases)
            else:
                candidates = self._owners_of(aliases, kind)
            if len(candidates) == 1:
                entity = self._entities[next(iter(candidates))]
            else:
                entity = self._entities.get(identity)
                if entity is not None and len(candidates) > 1:
                    identity = (kind, f"{key}#ambiguo")
                    entity = self._entities.get(identity)
                if entity is None:
                    entity = self._entities[identity] = Entity(kind, identity[1], len(candidates) > 1)

        if kind == "PERSONA" and alias_of is None and not entity.ambiguous:
            given, family = _name_parts(key)
            # Un apellido observado como alias no se convierte en nombre de pila.
            if family:
                entity._names = {(previous, surnames) for previous, surnames in entity._names if surnames}
                entity._names.add((given, family))
            elif not entity._names:
                entity._names.add((given, family))
            names = self._given(given)
            if len(names) == 1:
                given_forms = {form for form in {given, *names, *self._nicknames.get(next(iter(names)), ())}
                               if len(form) >= 2 and form not in _STOP_SINGLE_ALIASES}
                if given_forms:
                    aliases.update(_given_forms(spelling, given_forms))
        self._add_aliases(entity, aliases)
        self.note_variant(entity, surface)
        return entity

    def note_variant(self, entity: Entity, surface: str) -> None:
        entity.variants.add(" ".join(surface.split()))

    def _add_aliases(self, entity: Entity, aliases: set[str]) -> None:
        if entity.kind == "PERSONA":
            aliases = {
                alias for alias in aliases
                if any(len(part) >= 2 for part in alias.split())
                and (" " in alias or alias not in _STOP_SINGLE_ALIASES)
            }
        for alias in aliases - entity._aliases:
            self._owners[alias].add((entity.kind, entity.key))
        entity._aliases.update(aliases)

    def aliases(self, kind: str) -> set[str]:
        return {alias for alias, owners in self._owners.items() if any(owner[0] == kind for owner in owners)}

    @property
    def entities(self):
        return self._entities.values()

    def get(self, kind: str, key: str) -> Entity | None:
        return self._entities.get((kind, key))

    def _resolved(self, owners: set[tuple[str, str]], surface: str) -> Entity:
        kind = min({owner[0] for owner in owners}, key=lambda name: (_KIND_PRIORITY.get(name, 2), name))
        eligible = {owner for owner in owners if owner[0] == kind}
        if len(eligible) == 1:
            return self._entities[next(iter(eligible))]
        for owner in sorted(eligible):
            if self._entities[owner].ambiguous:
                return self._entities[owner]
        key = canonical_key(surface)
        identity = (kind, key)
        if identity in self._entities:
            identity = (kind, f"{key}#ambiguo")
        if identity not in self._entities:
            self._entities[identity] = Entity(kind, identity[1], ambiguous=True)
        entity = self._entities[identity]
        self._add_aliases(entity, {_exact_alias(surface)})
        return entity

    def exact(self, text: str, *, kinds=None, overlapping=False):
        kinds = {kind for kind, _ in self._entities} if kinds is None else set(kinds)
        if len(kinds) > 1:
            matches = [match for kind in sorted(kinds) for match in self.exact(text, kinds={kind})]
            if not overlapping:
                matches = _nonoverlapping(matches)
            yield from sorted(matches, key=lambda match: (match.start, -match.end))
            return
        aliases = {
            alias: {owner for owner in owners if owner[0] in kinds}
            for alias, owners in self._owners.items()
        }
        aliases = {alias: owners for alias, owners in aliases.items() if owners}
        if not text or not aliases:
            return
        folded, starts, ends = _fold_with_offsets(text)
        alternatives = [
            _NAME_SPACING.join(map(re.escape, alias.split()))
            for alias in sorted(aliases, key=lambda spelling: (-len(spelling), spelling))
        ]
        pattern = re.compile(r"(?<!\w)(?=(" + "|".join(alternatives) + r")(?!\w))")
        placeholders = list(_PLACEHOLDER.finditer(text))
        candidates = []
        for match in pattern.finditer(folded):
            start, end = starts[match.start(1)], ends[match.end(1) - 1]
            if any(start < protected.end() and end > protected.start() for protected in placeholders):
                continue
            candidates.append((start, end, aliases[" ".join(match[1].split())]))

        selected = []
        for start, end, owners in sorted(candidates, key=lambda span: (span[0] - span[1], span[0])):
            if any(start < other[1] and end > other[0] for other in selected):
                continue
            selected.append((start, end, owners))
        for start, end, owners in sorted(selected, key=lambda span: span[0]):
            surface = text[start:end]
            yield EntityMatch(start, end, self._resolved(owners, surface), surface)

    def fuzzy(self, text: str, is_word, *, kinds=None):
        kinds = {"PERSONA"} if kinds is None else kinds
        owners_by_word = defaultdict(set)
        for alias, owners in self._owners.items():
            eligible = {owner for owner in owners if owner[0] in kinds}
            if eligible:
                for part in _LETTERS.findall(alias):
                    if len(part) >= 4:
                        owners_by_word[part].update(eligible)
        if not owners_by_word:
            return

        @lru_cache(maxsize=None)
        def find_candidates(word):
            return [
                (spelling, owners)
                for spelling, owners in owners_by_word.items()
                if spelling != word and (
                    (1 <= len(spelling) - len(word) <= 2 and spelling.endswith(word))
                    or _one_edit(word, spelling)
                    or (len(word) >= 3 and 1 <= len(spelling) - len(word) <= 2 and spelling.startswith(word))
                )
            ]

        exact = list(self.exact(text, kinds=kinds))
        protected = sorted([(m.start, m.end) for m in exact]
                           + [m.span() for m in _PLACEHOLDER.finditer(text)])
        covered = iter(protected)
        span = next(covered, None)
        for match in _LETTERS.finditer(text):
            start, end = match.span()
            while span is not None and span[1] <= start:
                span = next(covered, None)
            if len(match[0]) < 2 or (span is not None and span[0] < end):
                continue
            word = _fold(match[0])
            candidates = find_candidates(word)
            if not candidates or word in owners_by_word:
                continue
            owners = set().union(*(owners for _, owners in candidates))
            line_start = text.rfind("\n", 0, start) + 1
            at_margin = not text[line_start:start].strip(" \t>|»“\"'-.")
            suffix = any(spelling.endswith(word) and 1 <= len(spelling) - len(word) <= 2
                         for spelling, _ in candidates)
            person_context = (_BEFORE_PERSON.search(text[max(0, start - 24):start])
                              or _AFTER_PERSON.match(text[end:end + 10]) or (at_margin and suffix))
            if not person_context and not match[0][0].isupper() and not at_margin:
                continue
            complete_enough = suffix or any(_one_edit(word, spelling) for spelling, _ in candidates)
            recovered = len(owners) == 1 and person_context and complete_enough and not is_word(word)
            # Un hallazgo ambiguo no crea una entidad nueva a partir de un token posiblemente ajeno.
            entity = self._entities[min(owners)]
            reason = "recuperado_en_barrido" if recovered else "revisar_truncado"
            yield EntityMatch(start, end, entity, match[0], reason)

    def load_seed(self, path: str | Path) -> None:
        path = Path(path)
        content = path.read_text(encoding="utf-8-sig")
        if path.suffix.casefold() == ".json":
            data = json.loads(content)
            if isinstance(data, dict):
                if not all(isinstance(values, list) for values in data.values()):
                    raise ValueError("Cada tipo de entidad de la semilla debe contener una lista de nombres.")
                data = [{"tipo": kind, "nombre": value} for kind, values in data.items() for value in values]
        else:
            data = [line.strip() for line in content.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        if not isinstance(data, list):
            raise ValueError("La semilla JSON debe ser una lista de nombres o un objeto agrupado por tipo.")
        entries = []
        for item in data:
            if isinstance(item, str):
                kind, name = "PERSONA", item
            elif isinstance(item, dict):
                kind, name = str(item.get("tipo", "")).upper(), item.get("nombre")
            else:
                raise ValueError("Cada entidad de la semilla debe ser un nombre o un objeto con tipo y nombre.")
            if kind not in {"PERSONA", "ORG"} or not isinstance(name, str) or not canonical_key(name):
                raise ValueError("La semilla debe identificar nombres de persona u organización válidos.")
            entries.append((kind, name))
        for kind, name in sorted(entries, key=lambda entry: (entry[0], -len(entry[1].split()), -len(entry[1]))):
            self.register(kind, name)

    def save(self, path: str | Path) -> None:
        path = Path(path)
        data = {
            "version": 1,
            "entidades": [{
                "tipo": entity.kind,
                "clave": entity.key,
                "ambigua": entity.ambiguous,
                "variantes": sorted(entity.variants),
                "placeholder": entity.placeholder,
                "alias": sorted(entity._aliases),
                "nombres": sorted(entity._names),
            } for entity in self._entities.values()],
        }
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, encoding="utf-8", delete=False) as file:
                temporary = Path(file.name)
                json.dump(data, file, ensure_ascii=False, indent=2)
            temporary.replace(path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    @classmethod
    def load(cls, path: str | Path, hypocoristics: dict[str, list[str]] | None = None):
        registry = cls(hypocoristics)
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if data.get("version") != 1:
            raise ValueError("Versión de registro de entidades incompatible.")
        placeholders = set()
        for record in data["entidades"]:
            entity = Entity(record["tipo"], record["clave"], record["ambigua"], set(record["variantes"]))
            placeholder = record.get("placeholder")
            if placeholder is not None:
                if (not re.fullmatch(rf"\[{re.escape(entity.kind)}_[1-9]\d*\]", placeholder)
                        or placeholder in placeholders):
                    raise ValueError("El registro contiene un identificador de sustitución inválido o duplicado.")
                placeholders.add(placeholder)
                entity.placeholder = placeholder
            entity._names = {(given, tuple(family)) for given, family in record["nombres"]}
            entity._aliases = set(record["alias"])
            identity = (entity.kind, entity.key)
            if identity in registry._entities:
                raise ValueError("El registro contiene una entidad duplicada.")
            registry._entities[identity] = entity
            for alias in entity._aliases:
                registry._owners[alias].add(identity)
        return registry


def _nonoverlapping(matches):
    ranked = sorted(matches, key=lambda match: (
        _KIND_PRIORITY.get(match.entity.kind, 2), match.start - match.end, match.start
    ))
    selected = []
    for match in ranked:
        if not any(match.start < other.end and match.end > other.start for other in selected):
            selected.append(match)
    return selected


def _one_edit(left: str, right: str) -> bool:
    if len(left) == len(right):
        return sum(a != b for a, b in zip(left, right)) == 1
    if len(left) > len(right):
        left, right = right, left
    if len(right) - len(left) != 1:
        return False
    index = next((index for index, (a, b) in enumerate(zip(left, right)) if a != b), len(left))
    return left[index:] == right[index + 1:]
