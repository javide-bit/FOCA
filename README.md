# 🛡️ Limpiador y Anonimizador Local de Archivos Markdown (.md)

Herramienta **100% local y offline**, sin conexión a internet ni dependencias externas, diseñada para buscar, eliminar o anonimizar datos personales y sensibles en archivos Markdown de forma segura y rápida.

---

## 🚀 Inicio Rápido

### Opción 1: Con doble clic en Windows
Haz doble clic en el archivo **`ejecutar.bat`**. Se abrirá directamente la interfaz gráfica de escritorio.

### Opción 2: Desde la consola / terminal
```bash
python main.py
```

---

## 📋 Reglas de Detección Incluidas

| Regla | Descripción | Ejemplo Detectado |
|---|---|---|
| **Emails** | Direcciones de correo electrónico | `usuario@empresa.com` |
| **Nombres y Apellidos** | Nombre(s) en minúsculas y Apellido(s) en MAYÚSCULAS | `Ana Maria LOPEZ RUIZ`, `Carlos SANCHEZ DIAZ` |
| **Teléfonos** | Números fijos y móviles (+34, España e internacionales) | `+34 612 34 56 78`, `912345678` |
| **Identificadores** | DNI, NIE y CIF | `12345678Z`, `X1234567T`, `B12345678` |
| **Direcciones IP** | IPv4 e IPv6 | `192.168.1.50`, `10.0.0.1` |
| **Tarjetas de Crédito** | Números de 15 a 16 dígitos | `4532-1234-5678-9010` |
| **Tokens / API Keys** | UUIDs, claves API, tokens Bearer | `Bearer abcdef1234567890` |
| **Comentarios HTML** | Bloques de notas ocultas | `<!-- Nota privada -->` |
| **Frontmatter YAML** | Metadatos iniciales del Markdown | `--- title: ... ---` |
| **Términos personalizados** | Palabras o nombres específicos configurables | Nombres de clientes, proyectos, etc. |

---

## ⚙️ Modos de Limpieza

1. **Sustituir por etiquetas (Anonimización)**: Reemplaza cada dato por su tipo (ej. `[EMAIL_ELIMINADO]`, `[ID_ELIMINADO]`) o una etiqueta fija personalizada como `[CONFIDENCIAL]`.
2. **Eliminación Total**: Borra por completo el texto o valor sensible.

---

## 💾 Opciones de Guardado Seguro

- **Nueva carpeta de salida (Recomendado)**: Exporta las versiones limpias a una carpeta seleccionada sin alterar los archivos originales.
- **Sobrescribir in situ**: Modifica los archivos originales con la opción de generar automáticamente copias de seguridad `.bak`.

---

## 💻 Uso por Línea de Comandos (CLI)

También puedes usar el script de forma desatendida o automatizada:

```bash
# Procesar una carpeta y guardar en otra:
python main.py ./mis_documentos -o ./documentos_limpios

# Eliminar completamente en vez de sustituir:
python main.py ./notas.md -m delete

# Añadir términos personalizados a borrar:
python main.py ./notas.md --custom-words "ProyectoTopSecret,ClienteX"
```
