"""
prepare_assets.py - Genera los iconos, favicon y versiones PNG optimizadas del logo de la FOCA.
"""
from PIL import Image, ImageDraw
import os

def generate_assets():
    src_path = "foca-logo.jpg"
    if not os.path.exists(src_path):
        print("No se encontró foca-logo.jpg")
        return

    img = Image.open(src_path).convert("RGBA")
    w, h = img.size
    print(f"Dimensiones originales: {w}x{h}")

    # 1. Crear versión con fondo transparente usando flood-fill desde las esquinas
    # Para no borrar el brillo blanco de los ojos, hacemos un flood fill desde los bordes.
    # Primero obtenemos una máscara de píxeles externos casi blancos (R, G, B > 242)
    # y conectados al borde exterior.
    
    # Creamos una imagen monocroma para segmentar el fondo
    bg_mask = Image.new("L", (w, h), 0)
    draw = ImageDraw.Draw(bg_mask)
    
    # Mapear los píxeles
    pixels = img.load()
    mask_pixels = bg_mask.load()
    
    # Marcamos candidatos a fondo exterior si son casi blancos
    for y in range(h):
        for x in range(w):
            r, g, b, a = pixels[x, y]
            if r >= 242 and g >= 242 and b >= 242:
                mask_pixels[x, y] = 255

    # Ahora floodfill desde las 4 esquinas sobre bg_mask
    ImageDraw.floodfill(bg_mask, (0, 0), 128)
    ImageDraw.floodfill(bg_mask, (w - 1, 0), 128)
    ImageDraw.floodfill(bg_mask, (0, h - 1), 128)
    ImageDraw.floodfill(bg_mask, (w - 1, h - 1), 128)

    # 128 es el fondo conectado al exterior. El resto (incluso blanco en ojos) se mantiene.
    img_transparent = img.copy()
    trans_pixels = img_transparent.load()
    
    for y in range(h):
        for x in range(w):
            val = mask_pixels[x, y]
            if val == 128:
                # Es fondo exterior
                trans_pixels[x, y] = (255, 255, 255, 0)
            elif trans_pixels[x, y][0] > 230 and trans_pixels[x, y][1] > 230 and trans_pixels[x, y][2] > 230:
                # Borde suave (anti-aliasing)
                # Si está cerca de un píxel transparente, suavizar alpha
                pass

    # Guardar versión transparente de alta resolución
    img_transparent.save("foca-logo-transparent.png", "PNG")
    print("Guardado: foca-logo-transparent.png")

    # Guardar versión estándar PNG
    img.save("foca-logo.png", "PNG")
    print("Guardado: foca-logo.png")

    # 2. Generar iconos de diferentes tamaños para la GUI (header, diálogos, etc.)
    sizes = [16, 24, 32, 48, 64, 96, 128, 256]
    resized_images = []
    
    for s in sizes:
        resized = img_transparent.resize((s, s), Image.Resampling.LANCZOS)
        resized.save(f"foca-logo-{s}.png", "PNG")
        resized_images.append(resized)
        print(f"Guardado: foca-logo-{s}.png")

    # 3. Generar el archivo .ICO con todas las resoluciones para Windows
    ico_sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    img_transparent.save("foca-logo.ico", format="ICO", sizes=ico_sizes)
    print("Guardado: foca-logo.ico (con tamaños 16, 24, 32, 48, 64, 128, 256)")

    # También favicon.ico
    img_transparent.save("favicon.ico", format="ICO", sizes=ico_sizes)
    print("Guardado: favicon.ico")

if __name__ == "__main__":
    generate_assets()
