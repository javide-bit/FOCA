# <img src="src/assets/foca-logo-64.png" width="48" height="48" alt="FOCA Logo" style="vertical-align: middle;"> FOCA v2.2 - Limpiador y Anonimizador Local de Documentos

Herramienta **100% local, offline y privada**, sin conexión a internet ni dependencias externas obligatorias, diseñada para buscar, eliminar, seudonimizar y auditar datos personales, sensibles y oficiales en documentos de múltiples formatos de forma segura y rápida.

---

## 🦭 Novedades y Capacidades en FOCA v2.0

- **Soporte Multi-Formato**:
  - 📝 **Markdown** (`.md`, `.markdown`) y texto plano (`.txt`, `.log`, `.csv`, `.json`).
  - 📄 **Microsoft Word** (`.docx`): Extracción automática de párrafos y tablas.
  - 📑 **Archivos PDF** (`.pdf`): Extracción y anonimización de texto con separación por páginas.
- **Identidad Visual y Favicon**:
  - Logotipo oficial de la FOCA integrado en el encabezado.
  - Favicon e icono nativo para la barra de tareas y título de Windows (`foca-logo.ico`).
- **🎭 Seudonimización Consistente (Coherencia Narrativa)**:
  - En lugar de sustituir todo por `[NOMBRE_ELIMINADO]`, asigna seudónimos únicos y coherentes (ej. `[PERSONA_1]`, `[PERSONA_2]`, `[DOMICILIO_1]`).
  - Si una persona aparece 10 veces en el documento, se reemplaza siempre por el mismo identificador para preservar el hilo conductor del relato.
  - Opción de exportar un diccionario de correspondencias en JSON (`correspondencias_seudonimos.json`) para trazabilidad autorizada.
- **📜 Certificado de Auditoría Criptográfica SHA-256 (RGPD / LOPD)**:
  - Genera automáticamente un informe formal (`certificado_auditoria_foca.md`) con las huellas digitales inmutables (SHA-256) antes y después de la limpieza.
  - Detalle minucioso de cada categoría y ocurrencia detectada (ideal para peritajes judiciales y justificación legal).
- **🖱️ Drag & Drop Nativo (Arrastrar y Soltar)**:
  - Arrastra archivos o carpetas directamente desde el Explorador de Windows a la ventana para cargarlos instantáneamente.
  - También compatible con pegar rutas del portapapeles mediante **Ctrl+V**.
- **🌙 Modo Oscuro y Modo Claro**:
  - Interruptor en el encabezado para alternar entre diseño oscuro y claro con un solo clic. Tu preferencia se recuerda automáticamente.
- **Previsualizador Comparativo (Diff Interactivo)**:
  - Scroll vertical y horizontal **sincronizado** entre el texto original y el texto anonimizado.
  - Resaltado en color (rojo suave en el original, verde suave en el limpio).
  - Copiar texto limpio al portapapeles o guardar copias individuales con 1 clic.
- **📦 Compilación a Ejecutable Portable (`FOCA.exe`)**:
  - Incluye script `compilar_exe.bat` para generar un ejecutable independiente de Windows que no requiere tener Python instalado.

---

## 🚀 Inicio Rápido

### Opción 1: Con doble clic en Windows
Haz doble clic en el archivo **`ejecutar.bat`**. Se abrirá directamente la interfaz gráfica de escritorio.

### Opción 2: Compilar como `.exe` portable
Haz doble clic en **`compilar_exe.bat`**. Se genera un único `deploy/v<versión>/FOCA.exe` autocontenido: no necesita Python, dependencias ni internet. Cópialo a cualquier equipo Windows (o a un USB) y ejecútalo; guarda su configuración (`foca_config.json`) a su lado.

### Opción 3: Desde la consola / terminal
```bash
python src/main.py
```

Opcional: `pip install sv-ttk` activa el tema moderno estilo Windows 11. Sin él, FOCA usa el tema clásico.

---

## 📋 Reglas de Detección Disponibles

Al abrir FOCA, todas las reglas aparecen marcadas. Puedes cambiar la selección antes de procesar los documentos.

| Regla | Descripción | Ejemplo Detectado |
|---|---|---|
| **Identificadores (DNI/NIE/CIF)** | Documentos de identidad españoles | `12345678Z`, `12345678-Z`, `X-1234567-T`, `B12345678` |
| **Cuentas Bancarias (IBAN)** | Códigos IBAN nacionales e internacionales | `ES12 3456 7890 12 3456789012`, `ES9820385778983000760234` |
| **Seguridad Social (NUSS)** | Números de afiliación a la Seguridad Social | `28 12345678 40`, `NUSS: 123456789012` |
| **Matrículas de Vehículos** | Matrículas formato moderno y clásico | `1234 BCD`, `M-1234-AB`, `GR-5678-CD` |
| **Nombres en Filiaciones** | Identificados en vía pública, denunciantes, filiados | `Identificado en vía pública LAURA GOMEZ PEREZ` |
| **Nombres de Padres** | Filiación familiar | `hijo de PEDRO Y MARIA`, `hija de Juan y Carmen` |
| **Domicilios y Direcciones** | Tras 'con domicilio en' (aunque siga en la línea siguiente) y vías citadas en el relato con número y piso | `con domicilio en CALLE ALTA 5 P01, GRANADA`, `Calle De Fraga, Número 5, Piso P01 A` |
| **Fechas/Lugares de Nacimiento** | Datos de natalidad en atestados y formularios | `nacido en MADRID el 01/01/1980` |
| **Números de Agente y Pólizas** | Número tras `C.P.`, `TIP`, `carné profesional`, `Instructor:`, `Secretario:` o `póliza` (conserva la etiqueta y el nº de atestado) | `C.P. 132.048`, `póliza de seguro 4970038` |
| **Zonas Geográficas** | CCAA, ciudades autónomas y provincias (lista editable con "✏️ Editar zonas"; ignora tildes y mayúsculas) | `Andalucía`, `CACERES`, `Castilla-La Mancha` |
| **Nombres de Personas** | Formato mixto ('Nombre APELLIDOS') o mayúsculas | `Ana Maria LOPEZ RUIZ`, `Carlos SANCHEZ DIAZ` |
| **Teléfonos** | Móviles y fijos (+34, 6xx, 7xx, 8xx, 9xx) | `+34 612 34 56 78`, `912345678` |
| **Emails** | Direcciones de correo electrónico | `usuario@empresa.com`, `contacto@organizacion.es` |
| **Direcciones IP** | IPv4 e IPv6 públicas o privadas | `192.168.1.50`, `10.0.0.1`, `fe80::1` |
| **Tarjetas de Crédito** | Formatos estándar de 16 dígitos | `4532-1234-5678-9010` |
| **Tokens / API Keys** | UUIDs, claves API, tokens Bearer | `Bearer abcdef1234567890`, `api_key = "..."` |
| **Comentarios HTML** | Bloques de notas ocultas | `<!-- Nota privada -->` |
| **Frontmatter YAML** | Metadatos iniciales del Markdown | `--- title: ... ---` |
| **Términos personalizados** | Palabras o nombres configurables por el usuario | Nombres de proyectos, empresas o clientes |

---

> **PDF escaneados o con el texto como imagen**: FOCA no hace OCR. Si un PDF no tiene capa de texto, lo marca como **SIN TEXTO**, no genera un `.md` vacío y lo indica en el certificado. Conviértelo antes con KIWI (OCR) y anonimiza el `.md` resultante.

## ⚙️ Modos de Anonimización

1. **Sustituir por etiquetas de tipo**: Reemplaza cada dato según su naturaleza (ej. `[EMAIL_ELIMINADO]`, `[DNI_ELIMINADO]`, `[IBAN_ELIMINADO]`).
2. **Seudonimización Consistente**: Sustituye por claves correlativas (`[PERSONA_1]`, `[DOMICILIO_1]`), manteniendo la coherencia de lectura.
3. **Máscara uniforme personalizada**: Reemplaza todas las coincidencias por un texto común (ej. `[REDACTADO]`, `[CONFIDENCIAL]` o `████████`).
4. **Eliminación Total**: Borra por completo el texto sensible del documento.

---

## 💻 Uso por Línea de Comandos (CLI)

```bash
# Anonimizar con todas las reglas activas y generar un certificado SHA-256.
python src/main.py ./mis_documentos -o ./documentos_limpios --audit

# Conservar los metadatos y comentarios de Markdown en esta operación.
python src/main.py ./notas.md -o ./documentos_limpios --disable yaml_frontmatter html_comments

# Seudonimización consistente exportando tabla de correspondencias en JSON:
python src/main.py ./atestado.docx -o ./limpios -m pseudonym --export-pseudonyms

# Procesar archivos PDF o Word directamente:
python src/main.py ./informe.pdf -o ./informes_limpios

# Eliminar completamente los datos en vez de sustituir por etiquetas:
python src/main.py ./notas.md -m delete
```

### Actas de declaración y lotes de un expediente

FOCA reconoce las actas por su cabecera o sus fórmulas policiales. Usa `--actas` si el OCR eliminó esas señales o si el lote incluye documentos relacionados. Carga el expediente completo en el orden de lectura para compartir los identificadores entre nombre completo, variantes y apodos.

```powershell
python src/main.py acta1.md acta2.md --actas -o C:/expediente/salida `
  --semilla C:/expediente/privado/entidades_semilla.json `
  --mapping-dir C:/expediente/privado/lote1
```

La semilla es opcional. Acepta un TXT con un nombre de persona por línea o un JSON como `{"PERSONA": ["Rosario Vidal"], "ORG": ["Clínica Almendro"]}`. La opción `--registro ruta.json` permite conservar los identificadores de personas y organizaciones entre ejecuciones del mismo expediente. Guarda la semilla y el registro en una carpeta privada.

| Dato | Política en actas | Cómo cambiarla |
|---|---|---|
| Organizaciones | Se sustituye el nombre completo | `--orgs conservar` conserva la organización entera |
| Zonas y municipio del domicilio | Se ocultan las zonas de la lista y los municipios detectados en domicilios | `--disable geo_zones` o desmarca Zonas Geográficas |
| Número de atestado | Se conserva | `--anonimizar-atestado` |
| Carnés profesionales | Se oculta el número y se conserva la etiqueta | `--disable ref_numbers` o desmarca Números de Agente y Pólizas |

Las copias de actas terminan en `.anon.md`. El modo habitual usa etiquetas con identificadores de lote. El informe `informe.md` recoge sustituciones, recuperaciones, cambios de tokens tras la limpieza OCR y casos de revisión, con número de documento, línea y desplazamiento. Un homónimo sin evidencia suficiente conserva un identificador propio. Un truncado que también es una palabra común queda señalado para revisión. Si el barrido final encuentra una forma exacta pendiente, la CLI devuelve código 2 y cancela la publicación del lote.

**`mapping.json` permite reidentificar.** Contiene los valores y variantes originales y debe mantenerse separado de las copias destinadas a compartir. FOCA lo guarda en `%LOCALAPPDATA%/FOCA/correspondencias/` o en la ruta privada de `--mapping-dir`. La tabla y el registro se guardan fuera de los repositorios Git y de las carpetas de salida.

Edita la lista de exclusión, los nombres de pila y los títulos válidos en `src/config/ocr.json`, y los apodos en `src/config/hipocoristicos.json`. `FOCA_CONFIG_DIR` permite usar otra carpeta de configuración. Para el filtro léxico, FOCA busca un diccionario Hunspell español instalado localmente, incluido el de LibreOffice. También puedes indicar `FOCA_SPANISH_DICTIONARY`; en equipos sin diccionario general se usa el vocabulario de respaldo de la configuración.

### Redacción de capturas y PDF visual

La regla de imágenes y adjuntos está activa al abrir FOCA y retira sus referencias del Markdown. Para conservar el diseño del PDF, la redacción visual admite zonas ya revisadas. Cada clave del JSON es un número de página desde 1 y cada rectángulo usa puntos medidos desde la esquina superior izquierda de la página visible.

```json
{"1": [[120, 155, 390, 300]], "3": [[410, 56, 505, 140]]}
```

```powershell
FOCA.exe original.pdf --visual-regions zonas.json --visual-output copia-visual.pdf
```

FOCA escribe un PDF nuevo con una imagen por página y borra las zonas indicadas en los píxeles. El PDF visual conserva la apariencia de las zonas restantes y requiere revisar también sus fotos y capturas.

---

## 📁 Estructura del proyecto

```
src/            código fuente (lo único que se edita)
src/assets/     iconos que usa la app y se empaquetan en el .exe
branding/       logos originales y prepare_assets.py (regenera iconos)
tests/          pruebas: python -m unittest discover -s tests
tools/          build_exe.py (compilación con PyInstaller)
deploy/vX.Y/    FOCA.exe generado (fuera de git; no editar a mano)
```
