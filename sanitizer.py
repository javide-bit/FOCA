"""
sanitizer.py - Motor robusto de sanitización y anonimización de texto en Markdown sin conexión.
Especializado en protección de documentos oficiales, electorales, policiales y notas privadas.
"""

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
    "INSPECTOR", "AGENTE", "SECRETARIO", "INSTRUCTOR", "PROVINCIA", "MUNICIPIO",
    "LOCALIDAD", "FECHA", "HORA", "PAGINA", "PÁGINA", "IMAGEN", "DOCUMENTO",
    "RELACION", "RELACIÓN", "FILIACION", "FILIACIÓN", "PERSONAS IMPLICADAS",
    "INTERVENCION", "INTERVENCIÓN", "HECHOS POLICIALES", "CLASE DE ACTUACION",
    "CLASE DE ACTUACIÓN", "NATURALEZA DE LUGAR", "ORIGEN DE LA ACTUACION",
    "ORIGEN DE LA ACTUACIÓN", "COLABORA OTRO CUERPO", "OTROS HECHOS",
    "JUNTA ELECTORAL", "MESA ELECTORAL", "COLEGIO ELECTORAL", "PARTIDO POLITICO",
    "PARTIDO POLÍTICO", "SUPERIORIDAD", "REPRESENTANTE", "ADMINISTRACION",
    "ADMINISTRACIÓN", "INSTRUCCION", "INSTRUCCIÓN", "DESCRIPCION", "DESCRIPCIÓN",
}


@dataclass
class SanitizeRule:
    id: str
    name: str
    description: str
    default_replacement: str
    enabled: bool = True


@dataclass
class SanitizeResult:
    original_text: str
    cleaned_text: str
    matches_count: Dict[str, int] = field(default_factory=dict)
    total_changes: int = 0


class MarkdownSanitizer:
    RULE_ORDER = [
        "yaml_frontmatter",
        "html_comments",
        "dni_nie_cif",
        "filiation_names",
        "parents_names",
        "addresses",
        "birth_details",
        "names_caps",
        "email",
        "phone",
        "ip_address",
        "credit_card",
        "api_key_token",
    ]

    def __init__(self, mode: str = "replace", mask_tag: Optional[str] = None):
        """
        :param mode: 'delete' (borrado completo) o 'replace' (sustituir por etiqueta)
        :param mask_tag: Texto a usar si se elige un reemplazo uniforme (ej: '[REDACTADO]').
        """
        self.mode = mode
        self.mask_tag = mask_tag
        self.rules: Dict[str, SanitizeRule] = self._build_default_rules()
        self.custom_words: List[str] = []
        self.custom_regex: List[Pattern] = []

    def _build_default_rules(self) -> Dict[str, SanitizeRule]:
        return {
            "dni_nie_cif": SanitizeRule(
                id="dni_nie_cif",
                name="Documentos de Identidad (DNI/NIE/CIF)",
                description="Detecta DNI/NIE con o sin guiones, puntos y espacios (ej. 12345678-Z, 12345678Z, X-1234567-T)",
                default_replacement="[DNI_ELIMINADO]",
                enabled=True,
            ),
            "filiation_names": SanitizeRule(
                id="filiation_names",
                name="Nombres en Filiaciones / Identificaciones",
                description="Detecta nombres tras 'Identificado en vía pública', 'Denunciante', 'Filiado', 'el que... con DNI'",
                default_replacement="[NOMBRE_ELIMINADO]",
                enabled=True,
            ),
            "parents_names": SanitizeRule(
                id="parents_names",
                name="Nombres de Padres / Filiación Familiar",
                description="Detecta fórmulas 'hijo de PEDRO Y MARIA' o 'hijo de Juan y Laura'",
                default_replacement="[PADRES_ELIMINADOS]",
                enabled=True,
            ),
            "addresses": SanitizeRule(
                id="addresses",
                name="Domicilios y Direcciones Privadas",
                description="Detecta fórmulas 'con domicilio en CALLE... / AVENIDA...'",
                default_replacement="[DOMICILIO_ELIMINADO]",
                enabled=True,
            ),
            "birth_details": SanitizeRule(
                id="birth_details",
                name="Fechas y Lugares de Nacimiento",
                description="Detecta fórmulas 'nacido en CIUDAD el DD/MM/AAAA'",
                default_replacement="[DATOS_NACIMIENTO_ELIMINADOS]",
                enabled=True,
            ),
            "names_caps": SanitizeRule(
                id="names_caps",
                name="Nombres de Personas (Formato 'Nombre APELLIDOS' o MAYÚSCULAS)",
                description="Detecta nombres tipo 'Ana Maria LOPEZ RUIZ' o 'LAURA GOMEZ PEREZ'",
                default_replacement="[NOMBRE_ELIMINADO]",
                enabled=True,
            ),
            "phone": SanitizeRule(
                id="phone",
                name="Números de Teléfono",
                description="Detecta números móviles y fijos de personas (+34, 6xx, 7xx, 9xx), protegiendo metadatos y fechas",
                default_replacement="[TELEFONO_ELIMINADO]",
                enabled=True,
            ),
            "email": SanitizeRule(
                id="email",
                name="Correos Electrónicos (Emails)",
                description="Detecta direcciones de email estándar",
                default_replacement="[EMAIL_ELIMINADO]",
                enabled=True,
            ),
            "ip_address": SanitizeRule(
                id="ip_address",
                name="Direcciones IP (IPv4 e IPv6)",
                description="Detecta IPs públicas y privadas",
                default_replacement="[IP_ELIMINADA]",
                enabled=True,
            ),
            "credit_card": SanitizeRule(
                id="credit_card",
                name="Tarjetas de Crédito",
                description="Detecta números de tarjetas con formato estándar (4x4 dígitos)",
                default_replacement="[TARJETA_ELIMINADA]",
                enabled=False,  # Desactivada por defecto para evitar falsos positivos con números de atestado de 16 dígitos
            ),
            "api_key_token": SanitizeRule(
                id="api_key_token",
                name="Tokens, UUIDs y Claves API",
                description="Detecta UUIDs, Bearer tokens y claves de acceso",
                default_replacement="[TOKEN_ELIMINADO]",
                enabled=True,
            ),
            "html_comments": SanitizeRule(
                id="html_comments",
                name="Comentarios ocultos (HTML/Markdown)",
                description="Elimina bloques de comentarios <!-- ... -->",
                default_replacement="",
                enabled=False,
            ),
            "yaml_frontmatter": SanitizeRule(
                id="yaml_frontmatter",
                name="Metadatos Frontmatter (YAML inicial)",
                description="Elimina el bloque de cabecera --- ... --- al inicio del archivo",
                default_replacement="",
                enabled=False,
            ),
        }

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> None:
        if rule_id in self.rules:
            self.rules[rule_id].enabled = enabled

    def set_custom_words(self, words: List[str]) -> None:
        self.custom_words = [w.strip() for w in words if w.strip()]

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

    def _get_rep(self, rule_id: str) -> str:
        if self.mode == "delete":
            return ""
        return self.mask_tag or self.rules[rule_id].default_replacement

    def sanitize(self, content: str) -> SanitizeResult:
        counts: Dict[str, int] = {}
        total_changes = 0

        # 0. Manejo de Frontmatter:
        # Si la regla yaml_frontmatter está DESACTIVADA, extraemos el bloque inicial --- ... ---
        # para que NINGUNA regla (teléfonos, fechas, etc.) lo altere ni lo destruya.
        frontmatter = ""
        body = content

        fm_match = re.match(r"\A(---\s*\n.*?\n---\s*\n?)", content, re.DOTALL)
        if fm_match:
            if self.rules.get("yaml_frontmatter") and self.rules["yaml_frontmatter"].enabled:
                # Si está activada, se eliminará el frontmatter
                body = content[len(fm_match.group(1)):]
                counts[self.rules["yaml_frontmatter"].name] = 1
                total_changes += 1
            else:
                # Si no está activada, proteger el bloque intacto
                frontmatter = fm_match.group(1)
                body = content[len(frontmatter):]

        # 1. HTML Comments
        if self.rules.get("html_comments") and self.rules["html_comments"].enabled:
            pattern = re.compile(r"<!--.*?-->", re.DOTALL)
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["html_comments"].name] = len(matches)
                total_changes += len(matches)
                body = pattern.sub(self._get_rep("html_comments"), body)

        # 2. DNI / NIE / CIF (con soporte para guiones, puntos y espacios)
        if self.rules.get("dni_nie_cif") and self.rules["dni_nie_cif"].enabled:
            pattern = re.compile(
                r"\b(?:[XYZxyz][\s.-]?\d{7}[\s.-]?[A-Za-z]|\d{8}[\s.-]?[A-Za-z]|[ABCDEFGHJKLMNPQRSUVWabcdefghjklmnpqrsuvw][\s.-]?\d{7}[\s.-]?[0-9A-Ja-j])\b"
            )
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["dni_nie_cif"].name] = len(matches)
                total_changes += len(matches)
                rep = self._get_rep("dni_nie_cif")
                body = pattern.sub(rep, body)

        # 3. Nombres en Filiaciones e Identificaciones Policiales / Electorales
        if self.rules.get("filiation_names") and self.rules["filiation_names"].enabled:
            # Captura nombres entre la fórmula de identificación y el siguiente dato (nacido / DNI / etc.)
            pattern = re.compile(
                r"(?i)\b(Identificado(?:\s+en\s+v[ií]a\s+p[uú]blica)?|Denunciante(?:\s+y/o\s+[a-záéíóúñ]+)?|filiad[oa](?:\s+como)?|el\s+que)\s+([A-ZÁÉÍÓÚÑa-záéíóúñ\s\-]{3,60}?)(?=,?\s+(?:nacid[oa]|con\s+DNI|con\s+NIE|hijo|pa[ií]s|de\s+nacionalidad))"
            )
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["filiation_names"].name] = len(matches)
                total_changes += len(matches)
                rep = self._get_rep("filiation_names")
                body = pattern.sub(lambda m: f"{m.group(1)} {rep}", body)

        # 4. Nombres de Padres (Filiación familiar)
        if self.rules.get("parents_names") and self.rules["parents_names"].enabled:
            pattern = re.compile(
                r"(?i)\b(hij[oa]s?\s+de\s+)([A-ZÁÉÍÓÚÑa-záéíóúñ\s,yY]{3,60}?)(?=,?\s*(?:con\s+domicilio|nacid|con\s+DNI|con\s+NIE|vecin|tel[eé]fono|\n|\r|$))"
            )
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["parents_names"].name] = len(matches)
                total_changes += len(matches)
                rep = self._get_rep("parents_names")
                if self.mode == "delete":
                    body = pattern.sub("", body)
                else:
                    body = pattern.sub(lambda m: f"{m.group(1)}{rep}", body)

        # 5. Domicilios y Direcciones Privadas
        if self.rules.get("addresses") and self.rules["addresses"].enabled:
            pattern = re.compile(
                r"(?i)\b(con\s+domicilio\s+en\s+)([^\n\r\|\.]{4,80}?)(?=,?\s*(?:tel[eé]fono|nacido|con\s+DNI|hijo|\.\s|\n|\r|\||$))"
            )
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["addresses"].name] = len(matches)
                total_changes += len(matches)
                rep = self._get_rep("addresses")
                if self.mode == "delete":
                    body = pattern.sub("", body)
                else:
                    body = pattern.sub(lambda m: f"{m.group(1)}{rep}", body)

        # 6. Fechas y Lugares de Nacimiento
        if self.rules.get("birth_details") and self.rules["birth_details"].enabled:
            pattern = re.compile(
                r"(?i)\b(nacid[oa]\s+en\s+)([A-ZÁÉÍÓÚÑa-záéíóúñ\s\(\)]{2,35}?)\s+(?:el(?:\s+d[ií]a)?\s+)(\d{1,2}[\/\.-]\d{1,2}[\/\.-]\d{2,4})"
            )
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["birth_details"].name] = len(matches)
                total_changes += len(matches)
                rep = self._get_rep("birth_details")
                if self.mode == "delete":
                    body = pattern.sub("", body)
                else:
                    body = pattern.sub(f"\\1{rep}", body)

        # 7. Nombres con Apellidos en Mayúsculas (Formato Mixto o Mayúsculas completas)
        if self.rules.get("names_caps") and self.rules["names_caps"].enabled:
            # Formato 1: Nombre(s) en minúsculas + Apellidos en MAYÚSCULAS
            # (ej: Ana Maria LOPEZ RUIZ, Carlos SANCHEZ DIAZ)
            pattern_mixed = re.compile(
                r"\b(?:[A-ZÁÉÍÓÚÑ][a-záéíóúñ]+(?:\s+(?:de\s+(?:la\s+)?|del\s+)?[A-ZÁÉÍÓÚÑ][a-záéíóúñ]+)?)\s+(?:(?:DE\s+(?:LA\s+)?|DEL\s+)?[A-ZÁÉÍÓÚÑ]{2,}(?:\s+(?:DE\s+(?:LA\s+)?|DEL\s+)?[A-ZÁÉÍÓÚÑ]{2,})?)\b"
            )
            
            # Formato 2: 2 a 4 palabras completamente en MAYÚSCULAS que sean nombres de personas
            # Excluyendo encabezados institucionales oficiales
            pattern_all_caps = re.compile(
                r"\b(?:[A-ZÁÉÍÓÚÑ]{3,}\s+(?:DE\s+(?:LA\s+)?|DEL\s+)?[A-ZÁÉÍÓÚÑ]{3,}(?:\s+(?:DE\s+(?:LA\s+)?|DEL\s+)?[A-ZÁÉÍÓÚÑ]{3,}){1,2})\b"
            )

            rep = self._get_rep("names_caps")

            def is_official(text_str: str) -> bool:
                normalized = re.sub(r"\s+", " ", text_str).strip().upper()
                for keyword in EXCLUDED_OFFICIAL_KEYWORDS:
                    if keyword in normalized:
                        return True
                return False

            def replace_all_caps(match):
                if is_official(match.group(0)):
                    return match.group(0)
                return rep

            matches_mixed = pattern_mixed.findall(body)
            body = pattern_mixed.sub(rep, body)

            # Para all_caps, contar cuántos fueron reemplazados realmente
            all_caps_count = 0
            for m in pattern_all_caps.finditer(body):
                if not is_official(m.group(0)):
                    all_caps_count += 1
            body = pattern_all_caps.sub(replace_all_caps, body)

            total_name_matches = len(matches_mixed) + all_caps_count
            if total_name_matches > 0:
                counts[self.rules["names_caps"].name] = total_name_matches
                total_changes += total_name_matches

        # 8. Emails
        if self.rules.get("email") and self.rules["email"].enabled:
            pattern = re.compile(r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\b", re.IGNORECASE)
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["email"].name] = len(matches)
                total_changes += len(matches)
                body = pattern.sub(self._get_rep("email"), body)

        # 9. Teléfonos (Protegido contra fechas ISO, timestamps de PDF y números de expediente)
        if self.rules.get("phone") and self.rules["phone"].enabled:
            # Detecta números telefónicos españoles (6xx, 7xx, 8xx, 9xx) precedidos opcionalmente por prefijo o etiqueta
            pattern = re.compile(
                r"(?i)(?<=\b)(?:(?:tel[eé]fonos?|tlf[s\.]?|m[oó]vil(?:es)?|tfno[s\.]?)\s*[:=]?\s*)?(?:\+34[\s.-]?)?(?:\b[6789]\d{2}[\s.-]?(?:\d{3}[\s.-]?\d{3}|\d{2}[\s.-]?\d{2}[\s.-]?\d{2})\b)"
            )
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["phone"].name] = len(matches)
                total_changes += len(matches)
                rep = self._get_rep("phone")
                body = pattern.sub(rep, body)

        # 10. Direcciones IP
        if self.rules.get("ip_address") and self.rules["ip_address"].enabled:
            pattern = re.compile(
                r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b|"
                r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"
            )
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["ip_address"].name] = len(matches)
                total_changes += len(matches)
                body = pattern.sub(self._get_rep("ip_address"), body)

        # 11. Tarjetas de Crédito (Requiere formato 4x4 con separadores)
        if self.rules.get("credit_card") and self.rules["credit_card"].enabled:
            pattern = re.compile(r"\b(?:\d{4}[ -]){3}\d{4}\b")
            matches = pattern.findall(body)
            if matches:
                counts[self.rules["credit_card"].name] = len(matches)
                total_changes += len(matches)
                body = pattern.sub(self._get_rep("credit_card"), body)

        # 12. API Keys, Tokens y UUIDs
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
                body = pattern.sub(self._get_rep("api_key_token"), body)

        # 13. Términos personalizados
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
                    body = pattern.sub(rep, body)
            if custom_count > 0:
                counts["Palabras Personalizadas"] = custom_count
                total_changes += custom_count

        # 14. Regex personalizados
        if self.custom_regex:
            regex_custom_count = 0
            for r_pattern in self.custom_regex:
                matches = r_pattern.findall(body)
                if matches:
                    c = len(matches)
                    regex_custom_count += c
                    rep = "" if self.mode == "delete" else (self.mask_tag or "[REDACTADO]")
                    body = r_pattern.sub(rep, body)
            if regex_custom_count > 0:
                counts["Regex Personalizados"] = regex_custom_count
                total_changes += regex_custom_count

        # Reconstruir texto final uniendo el frontmatter protegido con el cuerpo limpio
        final_text = frontmatter + body

        return SanitizeResult(
            original_text=content,
            cleaned_text=final_text,
            matches_count=counts,
            total_changes=total_changes,
        )
