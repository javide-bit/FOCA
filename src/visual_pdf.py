"""Genera un PDF visual con redacciones integradas en los píxeles de cada página."""

import json
import math
from pathlib import Path
import tempfile

import pymupdf as fitz


def redact_pdf_visual(source, destination, regions_file):
    """Cada clave JSON es una página desde 1 y cada región usa puntos de la página visible."""
    source, destination = Path(source), Path(destination)
    if source.resolve() == destination.resolve():
        raise ValueError("Selecciona un PDF de salida distinto al original.")
    regions = json.loads(Path(regions_file).read_text(encoding="utf-8-sig"))
    if not isinstance(regions, dict):
        raise ValueError("Las regiones deben agruparse por número de página.")

    with fitz.open(source) as original, fitz.open() as output:
        if not original.is_pdf or original.needs_pass or not len(original):
            raise ValueError("Se necesita un PDF legible, sin contraseña y con páginas.")
        masks = {}
        for number, boxes in regions.items():
            if not re_page_number(number, len(original)) or not isinstance(boxes, list):
                raise ValueError(f"Página o regiones inválidas: {number}.")
            page = original[int(number) - 1]
            masks[page.number] = []
            for box in boxes:
                if (not isinstance(box, list) or len(box) != 4
                        or any(type(x) not in (int, float) or not math.isfinite(x) for x in box)):
                    raise ValueError(f"Rectángulo inválido en la página {number}.")
                rect = fitz.Rect(box)
                if rect.is_empty or not page.rect.contains(rect):
                    raise ValueError(f"Rectángulo fuera de la página {number}.")
                masks[page.number].append(rect)

        scale = fitz.Matrix(2, 2)
        for page in original:
            image = page.get_pixmap(matrix=scale, colorspace=fitz.csRGB, alpha=False)
            for rect in masks.get(page.number, ()):
                area = rect * scale
                pixels = fitz.IRect(math.floor(area.x0), math.floor(area.y0),
                                    math.ceil(area.x1), math.ceil(area.y1))
                image.set_rect(pixels, (0, 0, 0))
            new_page = output.new_page(width=page.rect.width, height=page.rect.height)
            new_page.insert_image(new_page.rect, pixmap=image)

        # El PDF se escribe desde cero y solo contiene los píxeles resultantes.
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(suffix=".pdf", dir=destination.parent, delete=False) as temp:
            scratch = Path(temp.name)
        try:
            output.save(scratch, garbage=4, deflate=True)
            scratch.replace(destination)
        finally:
            scratch.unlink(missing_ok=True)


def re_page_number(value, total):
    return value.isascii() and value.isdecimal() and 1 <= int(value) <= total and str(int(value)) == value
