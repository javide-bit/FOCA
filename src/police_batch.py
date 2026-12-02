"""Detección, resolución y verificación de datos personales en un lote de actas."""

import re
from collections import Counter, defaultdict
from copy import copy
from dataclasses import dataclass, field
from difflib import SequenceMatcher

from markdown_links import texto_para_nombres
from sanitizer import (
    ChangeLogItem, SanitizeResult, _BIRTH_DETAILS, _EMAIL_PATTERN, _IBAN_PATTERN,
    _LICENSE_PLATE_PATTERN, _name_key, cargar_ner,
)


_ACTA = re.compile(r"\bacta\s+de\s+declaraci[oó]n\b", re.I)
_RITUAL = re.compile(r"\b(?:p?reguntad[oa]s?|manifiestan?|atestado|instructor|secretario)\b", re.I)
_FRONTMATTER = re.compile(r"\A(---\s*\n.*?\n---\s*\n?)", re.DOTALL)
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
_FIELD = re.compile(
    r"\b(?P<label>acredita[ \t]+ser|denunciante(?:[ \t]+y/o[ \t]+testigo)?|"
    r"filiad[oa](?:[ \t]+como)?|identificad[oa](?:[ \t]+en[ \t]+v[ií]a[ \t]+p[uú]blica)?|"
    r"conocid[oa][ \t]+como|apodad[oa]|alias|llamad[oa]|hij[oa]s?[ \t]+de)"
    r"(?P<sep>[ \t:*]+)(?:\n[ \t]*)?(?:D(?:ña|na|ª)?\.[ \t]*)?", re.I,
)
_BEFORE_NARRATIVE_ROLE = re.compile(r"\b(?:el|la|al|del|dicho|dicha|este|esta|ese|esa|un|una|como|de)[ \t]+$", re.I)
_FILIATION_AFTER = re.compile(
    r"\s*,?\s*(?:nacid[oa]|hij[oa]|con[ \t]+(?:DNI|NIE|domicilio)|pa[ií]s|de[ \t]+nacionalidad)\b", re.I
)
_UPPER = r"[A-ZÁÉÍÓÚÜÑ][^\W\d_]*(?:[-’'][^\W\d_]+)*"
_UPPER_START = re.compile(rf"(?<!\w){_UPPER}(?!\w)")
_PARTICLE = r"(?i:de[ \t]+(?:la[ \t]+|las[ \t]+|los[ \t]+)?|del[ \t]+)"
_TITLED = re.compile(rf"(?<!\w){_UPPER}(?:[ \t]+(?:{_PARTICLE})?{_UPPER}){{0,4}}(?!\w)")
_ANY_FIELD_NAME = re.compile(r"[^\W\d_]+(?:[-’'][^\W\d_]+)*(?:[ \t]+[^\W\d_]+(?:[-’'][^\W\d_]+)*){0,6}")
_FIELD_END = re.compile(
    r"\s*(?:[,.;:]|$|(?:nacid[oa]|hij[oa]|con[ \t]+(?:DNI|NIE|domicilio)|"
    r"de[ \t]+nacionalidad|manifiesta|p?reguntad[oa])\b)", re.I,
)
_QUOTE = re.compile(r'«[^»\n]*»|“[^”\n]*”|"[^"\n]*"')
_DEPENDENCY = re.compile(r"\bdependencia[ \t]*:[ \t]*(?P<value>[^\r\n;|]+)", re.I)
_PERSON_CUE = re.compile(r"\b(?:a|con|llam[oó]|dijo|pregunt[oó]|seg[uú]n)[ \t]+$", re.I)
_TOKEN = re.compile(r"\w+", re.UNICODE)
_PLACEHOLDER = re.compile(r"\[[A-ZÁÉÍÓÚÑ_]+(?:_\d+)?\]")
_NUMBERED = re.compile(r"\[([A-ZÁÉÍÓÚÑ_]+)_(\d+)\]")
_ALPHA = re.compile(r"[^\W\d_]+")
_PERSON_RULES = {"filiation_names", "parents_names", "names_ner", "names_caps"}
_LABELS = {"organizations": "Organizaciones", "carne": "Carnés profesionales", "atestado": "Números de atestado"}


class ResidualError(ValueError):
    """Una forma conocida sobrevivió a la última verificación."""


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    category: str
    rule_id: str
    identity: str
    replace: bool = True
    ambiguous: bool = False


@dataclass(frozen=True)
class Review:
    reason: str
    document: int
    line: int
    offset: int
    context: str


@dataclass
class BatchResult:
    results: list[SanitizeResult]
    police_documents: tuple[int, ...] = ()
    mapping: list[dict] = field(default_factory=list)
    reviews: list[Review] = field(default_factory=list)
    counts: Counter = field(default_factory=Counter)
    recovered: int = 0
    changed_tokens: int = 0
    reference_tokens: int = 0
    registry: object = None

    @property
    def altered_token_rate(self):
        return self.changed_tokens / max(self.reference_tokens, 1)

    def report(self):
        lines = ["# Informe de anonimización de actas", "",
                 f"- Actas procesadas: {len(self.police_documents)}",
                 "- Coincidencias exactas residuales: 0",
                 f"- Recuperaciones en barrido: {self.recovered}",
                 f"- Tokens no PII alterados tras la limpieza OCR: {self.altered_token_rate:.2%} "
                 f"({self.changed_tokens}/{self.reference_tokens})", "", "## Sustituciones por tipo", ""]
        lines.extend(f"- {kind}: {count}" for kind, count in sorted(self.counts.items()))
        lines.extend(["", "## Revisar", ""])
        if not self.reviews:
            lines.append("Sin coincidencias para revisión.")
        for item in self.reviews:
            lines.append(f"- `{item.reason}` en documento {item.document}, línea {item.line}, "
                         f"desplazamiento {item.offset}. `{item.context}`")
        return "\n".join(lines) + "\n"


def is_police_document(text):
    signals = {match[0].casefold() for match in _RITUAL.finditer(text)}
    return bool(_ACTA.search(text) or ({"atestado", "manifiesta"} <= signals)
                or ("manifiesta" in signals and any(s.startswith(("preguntad", "reguntad")) for s in signals)))


def _overlap(start, end, spans):
    return any(start < span.end and span.start < end for span in spans)


def _select(spans):
    priority = {"ORG": 4, "PERSONA": 2, "ZONA": 1}
    ordered = sorted(spans, key=lambda span: (-priority.get(span.category, 3),
                                             span.start - span.end, span.start, span.rule_id))
    selected = []
    for span in ordered:
        if not _overlap(span.start, span.end, selected):
            selected.append(span)
    return sorted(selected, key=lambda span: span.start)


def _shared_spans(text, engine):
    for rule, category, pattern in (("email", "EMAIL", _EMAIL_PATTERN), ("iban", "IBAN", _IBAN_PATTERN),
                                    ("license_plate", "MATRICULA", _LICENSE_PLATE_PATTERN)):
        if engine.rules[rule].enabled:
            for match in pattern.finditer(text):
                yield Span(match.start(), match.end(), category, rule, match[0])
    if engine.rules["birth_details"].enabled:
        for match in _BIRTH_DETAILS.finditer(text):
            identity = " ".join((match[2] + " " + match[3]).casefold().split())
            yield Span(match.start(2), match.end(3), "NACIMIENTO", "birth_details", identity)


def _candidates(text, blocked, engine, registry):
    from ocr_normalization import detection_copy, given_names, is_spanish_word, person_span

    known = registry.aliases("PERSONA")
    view = list(texto_para_nombres(text))
    for field in _DEPENDENCY.finditer(text):
        start, end = field.span("value")
        view[start:end] = " " * (end - start)
    for span in blocked:
        if span.category != "ZONA":
            view[span.start:span.end] = " " * (span.end - span.start)
    view = "".join(view)
    candidates = {}
    reviews = []

    def add(start, end, rule_id, strong=False, report=False):
        bounds = person_span(view, start, end, known, strong=strong)
        if bounds is None:
            if report and not is_spanish_word(view[start:end]) and _ALPHA.fullmatch(view[start:end]):
                reviews.append((start, end, "baja_confianza"))
            return
        start, end = bounds
        if _overlap(start, end, [s for s in blocked if s.category != "ZONA"]):
            return
        if (start, end) not in candidates:
            candidates[start, end] = rule_id

    first_names = given_names()
    for field in _FIELD.finditer(text):
        label = field["label"].casefold()
        rule = "parents_names" if label.startswith(("hijo", "hija")) else "filiation_names"
        if not engine.rules[rule].enabled:
            continue
        titled = _TITLED.match(view, field.end())
        if label.startswith(("denunciante", "filiad", "identificad")) and ":" not in field["sep"]:
            if _BEFORE_NARRATIVE_ROLE.search(text[max(0, field.start() - 18):field.start()]):
                if not (titled and _FILIATION_AFTER.match(text, titled.end())):
                    continue
        name = titled or _ANY_FIELD_NAME.match(view, field.end())
        if not name:
            continue
        if titled is None:
            words = _ALPHA.findall(name[0])
            if not words:
                continue
            has_filiation = bool(_FILIATION_AFTER.match(text, name.end()))
            if not has_filiation:
                if not _FIELD_END.match(text, name.end()) or len(words) > 3:
                    continue
                if is_spanish_word(words[0]) and _name_key(words[0]) not in first_names:
                    continue
                if all(is_spanish_word(w) and _name_key(w) not in first_names for w in words):
                    continue
        if name[0][0].isupper() or _FIELD_END.match(text, name.end()):
            add(name.start(), name.end(), rule, strong=True)
            if rule == "parents_names":
                conjunction = re.compile(r"[ \t]+y[ \t]+", re.I).match(view, name.end())
                second = _TITLED.match(view, conjunction.end()) if conjunction else None
                if second:
                    add(second.start(), second.end(), rule, strong=True)

    if engine.rules["names_ner"].enabled:
        nlp = cargar_ner()
        if nlp is not None:
            detection = detection_copy(view, known)
            nlp.max_length = max(nlp.max_length, len(detection.text) + 1)
            for entity in nlp(detection.text).ents:
                if entity.label_ in {"PER", "PERSON"}:
                    start, end = detection.original_span(entity.start_char, entity.end_char)
                    add(start, end, "names_ner", report=True)

    if engine.rules["names_caps"].enabled:
        accepted_end = 0
        for token in _UPPER_START.finditer(view):
            if token.start() < accepted_end:
                continue
            match = _TITLED.match(view, token.start())
            start, end = match.span()
            bounds = person_span(view, start, end, known)
            if bounds:
                words = _ALPHA.findall(view[slice(*bounds)])
                if not words or not any(len(w) >= 2 for w in words):
                    continue
                first_is_name = _name_key(words[0]) in first_names
                uncommon = len(words[0]) >= 2 and not is_spanish_word(words[0])
                full_name = (len(words) >= 2 and len(words[-1]) >= 2
                             and (first_is_name or (uncommon and not is_spanish_word(words[-1]))))
                name_context = _PERSON_CUE.search(view[max(0, start - 24):start])
                given_name = len(words) == 1 and first_is_name and (uncommon or name_context)
                if full_name or given_name:
                    add(start, end, "names_caps")
                    accepted_end = bounds[1]

    return [(start, end, rule) for (start, end), rule in candidates.items()], reviews


def _apply(text, spans, substitutions):
    pieces = []
    position = 0
    for span, substitution in zip(spans, substitutions):
        pieces.extend((text[position:span.start], substitution))
        position = span.end
    pieces.append(text[position:])
    return "".join(pieces)


def _gap_view(text, spans):
    return _apply(text, spans, ["\ue020" * (s.end - s.start) for s in spans])


def _exact(text, registry, *, orgs, check_person_span=True):
    from ocr_normalization import person_span

    for kind in ("ORG", "PERSONA"):
        for match in registry.exact(text, kinds={kind}):
            if kind == "PERSONA" and check_person_span:
                bounds = person_span(text, match.start, match.end, (match.surface,), strong=True)
                if bounds != (match.start, match.end):
                    continue
            yield Span(match.start, match.end, kind, "organizations" if kind == "ORG" else "names_ner",
                       match.entity.key, kind != "ORG" or orgs == "anonimizar", match.entity.ambiguous)


def _mark_review(source, mapped, issue, document, *, pre_mapped=None, base_offset=0):
    start, end, reason = issue
    orig_start, orig_end = mapped.original_span(start, end)
    if pre_mapped is not None:
        orig_start, _ = pre_mapped.original_span(orig_start, orig_end)
    offset = base_offset + orig_start
    # Los alrededores pueden contener otros candidatos. Solo se muestran las palabras
    # de la plantilla y los marcadores ya sustituidos.
    lo, hi = max(0, start - 40), min(len(mapped.text), end + 40)
    safe = re.compile(r"\b(?:de|del|a|le|el|la|es|en|con|y|marido|mujer|esposa|manifiesta)\b", re.I)
    fragment = mapped.text[lo:start] + " [REVISAR] " + mapped.text[end:hi]
    fragment = re.sub(r"\[REVISAR\]|\w+", lambda m: m[0] if m[0] == "[REVISAR]" or safe.fullmatch(m[0]) else "…", fragment)
    return Review(reason, document, source.count("\n", 0, offset) + 1, offset,
                  " ".join(fragment.replace("`", "'").split()))


def _rate(expected, actual, generic_changes):
    # Excluir tanto la PII que el detector de actas ya sustituyó como los tramos
    # adicionales que detectan las reglas compartidas (correo, IBAN, etc.).
    for original, replacement in generic_changes:
        expected = expected.replace(original, " ", 1) if original else expected
        actual = actual.replace(replacement, " ", 1) if replacement else actual
    source_tokens = _TOKEN.findall(_PLACEHOLDER.sub(" ", expected))
    final_tokens = _TOKEN.findall(_PLACEHOLDER.sub(" ", actual))
    edits = sum(max(i2 - i1, j2 - j1) for name, i1, i2, j1, j2 in
                SequenceMatcher(None, source_tokens, final_tokens, autojunk=False).get_opcodes() if name != "equal")
    return edits, len(source_tokens)


def sanitize_batch(engine, contents, *, police, seed_path, registry_path, orgs, atestado, carnes):
    contents = list(contents)
    indices = tuple(i for i, text in enumerate(contents)
                    if police is True or (police is None and is_police_document(text)))
    if not indices:
        return BatchResult([engine._sanitize_generic(text) for text in contents])

    from pathlib import Path

    from entity_registry import EntityRegistry, canonical_key
    from ocr_normalization import MappedText, clean_ocr, is_spanish_word
    from police_rules import detect_police_spans, find_known_streets, street_base

    registry_path = Path(registry_path) if registry_path else None
    registry = EntityRegistry.load(registry_path) if registry_path and registry_path.is_file() else EntityRegistry()
    if seed_path:
        registry.load_seed(seed_path)
    batch = BatchResult([], indices, registry=registry)
    enabled = lambda rule: engine.rules[rule].enabled
    frontmatter_kept = {}
    pre_ledger = defaultdict(list)
    pre_mapped_docs = {}
    body_offsets = {}
    mapped_docs = {}
    for i in indices:
        source = contents[i]
        fm_match = _FRONTMATTER.match(source)
        fm_text = fm_match.group(1) if fm_match else ""
        body_source = source[len(fm_text):]
        body_offsets[i] = len(fm_text)
        if fm_text and enabled("yaml_frontmatter"):
            frontmatter_kept[i] = ""
            pre_ledger[i].append(ChangeLogItem(
                "yaml_frontmatter", engine.rules["yaml_frontmatter"].name, fm_text[:40] + "...", ""
            ))
        else:
            frontmatter_kept[i] = fm_text
        if enabled("html_comments"):
            comment_edits = []
            for match in _HTML_COMMENT.finditer(body_source):
                comment_edits.append((match.start(), match.end(), ""))
                snippet = match[0][:35] + ("..." if len(match[0]) > 35 else "")
                pre_ledger[i].append(ChangeLogItem("html_comments", engine.rules["html_comments"].name, snippet, ""))
            pre_mapped = MappedText(body_source)._edit(comment_edits)
        else:
            pre_mapped = MappedText(body_source)
        pre_mapped_docs[i] = pre_mapped
        mapped_docs[i] = clean_ocr(pre_mapped.text)

    supplementary = {i: detect_police_spans(mapped.text, orgs=orgs, atestado=atestado,
                      carnes=enabled("ref_numbers") if carnes is None else carnes, addresses=enabled("addresses"),
                      dni=enabled("dni_nie_cif"), phones=enabled("phone"), geo=enabled("geo_zones"),
                      geo_pattern=engine.geo_pattern) for i, mapped in mapped_docs.items()}
    if enabled("addresses"):
        street_owners = defaultdict(set)
        for i, spans in supplementary.items():
            doc_text = mapped_docs[i].text
            for span in spans:
                if span.category == "DOMICILIO":
                    base = street_base(doc_text[span.start:span.end])
                    if base:
                        street_owners[_name_key(base)].add(span.identity)
        street_identities = {
            base_key: next(iter(ids)) if len(ids) == 1 else base_key
            for base_key, ids in street_owners.items()
        }
        if street_identities:
            for i, mapped in mapped_docs.items():
                supplementary[i] = _select([*supplementary[i], *find_known_streets(mapped.text, street_identities)])
    for i, mapped in mapped_docs.items():
        supplementary[i] = _select([*supplementary[i], *_shared_spans(mapped.text, engine)])
    if engine.geo_pattern and enabled("geo_zones"):
        for i, mapped in mapped_docs.items():
            supplementary[i].extend(Span(match.start(), match.end(), "ZONA", "geo_zones", _name_key(match[0]))
                                    for match in engine.geo_pattern.finditer(mapped.text)
                                    if not _overlap(match.start(), match.end(), supplementary[i]))
    detections = []
    issues = defaultdict(list)
    for i, mapped in mapped_docs.items():
        candidates, reviews = _candidates(mapped.text, supplementary[i], engine, registry)
        detections.extend((i, start, end, rule) for start, end, rule in candidates)
        issues[i].extend(reviews)

    detected = defaultdict(list)
    # Resolver los nombres completos antes que las menciones breves para detectar homónimos.
    def evidence(item):
        i, start, end, rule = item
        return (-len(canonical_key(mapped_docs[i].text[start:end]).split()),
                rule != "filiation_names", i, start)

    for i, start, end, rule in sorted(detections, key=evidence):
        surface = mapped_docs[i].text[start:end]
        entity = registry.register("PERSONA", surface)
        detected[i].append(Span(start, end, "PERSONA", rule, entity.key))
        if entity.ambiguous:
            issues[i].append((start, end, "fusion_ambigua"))

    for i, spans in supplementary.items():
        for span in spans:
            if span.category == "ORG" and (span.replace or orgs == "conservar"):
                registry.register("ORG", mapped_docs[i].text[span.start:span.end])

    rows = {}
    private_tags = {}
    counters = Counter()
    for i in indices:
        for kind, number in _NUMBERED.findall(contents[i]):
            counters[kind] = max(counters[kind], int(number))
    for entity in registry.entities:
        if entity.placeholder:
            private_tags[entity.kind, entity.key] = entity.placeholder
            counters[entity.kind] = max(counters[entity.kind], int(entity.placeholder.rsplit("_", 1)[1][:-1]))

    def tag(category, identity):
        key = (category, identity)
        if key not in private_tags:
            counters[category] += 1
            private_tags[key] = f"[{category}_{counters[category]}]"
        return private_tags[key]

    def track(category, placeholder, surface, doc):
        row = rows.setdefault(placeholder, {"placeholder": placeholder, "tipo": category,
                              "variantes": set(), "documentos": set(), "ocurrencias": 0})
        row["variantes"].add(surface)
        row["documentos"].add(doc)
        row["ocurrencias"] += 1
        batch.counts[category] += 1

    # Las reglas generales reutilizan el mismo catálogo, preservando las decisiones del detector de actas.
    misc = copy(engine)
    misc.rules = {key: copy(rule) for key, rule in engine.rules.items()}
    misc.mode = "pseudonym"
    misc.mask_tag = None
    misc._get_entity_rep = lambda category, rule_id, value, identity=None: tag(
        category, identity if identity is not None else " ".join(value.split()))
    for rule in _PERSON_RULES | {"addresses", "geo_zones", "email", "iban", "license_plate", "birth_details",
                                 "yaml_frontmatter", "html_comments"}:
        misc.set_rule_enabled(rule, False)

    for i, source in enumerate(contents):
        if i not in mapped_docs:
            batch.results.append(engine._sanitize_generic(source))
            continue
        mapped = mapped_docs[i]
        text = mapped.text
        rules = []
        for span in supplementary[i]:
            identity = span.identity
            if span.category == "ORG" and (span.replace or orgs == "conservar"):
                identity = registry.register("ORG", text[span.start:span.end]).key
            rules.append(Span(span.start, span.end, span.category, span.rule_id, identity, span.replace))
        quotes = [m.span() for m in _QUOTE.finditer(text)]
        known = [s for s in _exact(text, registry, orgs=orgs) if s.category == "ORG"
                 or any(start <= s.start < s.end <= end for start, end in quotes)]
        spans = _select([*rules, *detected[i], *known])
        gaps = _gap_view(text, spans)
        exact = list(_exact(gaps, registry, orgs=orgs))
        for match in registry.fuzzy(gaps, is_spanish_word, kinds={"PERSONA"}):
            if _overlap(match.start, match.end, exact):
                continue
            if match.reason == "revisar_truncado":
                issues[i].append((match.start, match.end, match.reason))
            else:
                exact.append(Span(match.start, match.end, "PERSONA", "names_ner", match.entity.key))
        residual = _select(exact)
        batch.recovered += sum(s.replace for s in residual)
        issues[i].extend((s.start, s.end, "recuperado_en_barrido") for s in residual if s.replace)
        spans = sorted([*spans, *residual], key=lambda s: s.start)
        issues[i].extend((s.start, s.end, "fusion_ambigua") for s in spans if s.ambiguous)

        substitutions = []
        expected = []
        ledger = list(pre_ledger[i])
        reserved = {}
        for span in spans:
            original = text[span.start:span.end]
            marker = "\ue021" + "".join(chr(0xE040 + int(c, 16)) for c in f"{len(reserved):x}") + "\ue022"
            while marker in text:
                marker += "\ue022"
            replacement = original
            if span.replace:
                placeholder = tag(span.category, span.identity)
                track(span.category, placeholder, original, i + 1)
                if span.category in {"PERSONA", "ORG"}:
                    registry.note_variant(registry.get(span.category, span.identity), original)
                replacement = "" if engine.mode == "delete" else (engine.mask_tag or placeholder)
                name = _LABELS.get(span.rule_id) or engine.rules[span.rule_id].name
                ledger.append(ChangeLogItem(span.rule_id, name, original, replacement))
            expected.append(" " if span.replace else original)
            substitutions.append(marker)
            reserved[marker] = (replacement, span.replace)

        generic = misc._sanitize_generic(_apply(text, spans, substitutions))
        verification = generic.cleaned_text
        cleaned = generic.cleaned_text
        for marker, (replacement, redacted) in reserved.items():
            verification = verification.replace(marker, replacement if redacted else "\ue020")
            cleaned = cleaned.replace(marker, replacement)
        generic_spans = []
        generic_tags = {}
        for change in generic.changes_log:
            classification = _NUMBERED.fullmatch(change.replacement)
            replacement = change.replacement
            if classification:
                track(classification[1], replacement, change.original, i + 1)
            if replacement and change.rule_id != "visual_assets":
                generic_tags[replacement] = "" if engine.mode == "delete" else (engine.mask_tag or replacement)
                replacement = generic_tags[replacement]
            generic_spans.append((change.original, replacement))
            ledger.append(ChangeLogItem(change.rule_id, change.rule_name, change.original, replacement))
        for old, new in generic_tags.items():
            if new != old:
                cleaned = cleaned.replace(old, new)
                verification = verification.replace(old, new)
        if any(s.replace for s in _exact(verification, registry, orgs=orgs, check_person_span=False)):
            raise ResidualError(f"El documento {i + 1} conserva una forma conocida. Se canceló la salida del lote.")
        altered, total = _rate(_apply(text, spans, expected), cleaned, generic_spans)
        batch.changed_tokens += altered
        batch.reference_tokens += total
        batch.reviews.extend(
            _mark_review(source, mapped, issue, i + 1, pre_mapped=pre_mapped_docs[i], base_offset=body_offsets[i])
            for issue in sorted(set(issues[i]))
        )
        counts = dict(Counter(change.rule_name for change in ledger))
        batch.results.append(SanitizeResult(source, frontmatter_kept[i] + cleaned, counts, len(ledger), ledger,
                                            path_name_pattern=_path_pattern(registry)))

    for entity in registry.entities:
        entity.placeholder = private_tags.get((entity.kind, entity.key))
    batch.mapping = [dict(row, variantes=sorted(row["variantes"]), documentos=sorted(row["documentos"]))
                     for row in rows.values()]
    return batch


def _path_pattern(registry):
    names = {_name_key(name) for name in registry.aliases("PERSONA") if len(name) >= 3}
    return re.compile(r"(?<!\w)(?:" + "|".join(map(re.escape, sorted(names))) + r")(?!\w)") if names else None
