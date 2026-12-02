"""
gui.py - Interfaz gráfica de usuario moderna para FOCA v2.0.
Limpiador y Anonimizador Local de Documentos (Markdown, PDF, Word, TXT).
100% Local, Offline y Seguro. Soporta Drag & Drop, Modo Oscuro, Seudonimización y Certificados SHA-256.
"""

import json
import os
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List, Optional, Set

from sanitizer import MarkdownSanitizer, SanitizeResult, ChangeLogItem, GEO_ZONES, APP_VERSION
from audit_report import AuditReporter, calculate_sha256
import file_handlers

try:
    import windnd
    HAS_WINDND = True
except ImportError:
    HAS_WINDND = False

try:
    import sv_ttk  # Tema Sun Valley (estilo Windows 11), opcional
    HAS_SVTTK = True
except ImportError:
    HAS_SVTTK = False

if getattr(sys, "frozen", False):
    # Ejecutable PyInstaller: logos dentro del bundle, config junto al .exe (portable, sobrevive al cierre)
    ASSETS_DIR = os.path.join(sys._MEIPASS, "assets")
    CONFIG_DIR = os.path.dirname(sys.executable)
else:
    ASSETS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")
    CONFIG_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(CONFIG_DIR, "foca_config.json")


class MarkdownSanitizerGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(f"FOCA v{APP_VERSION} - Limpiador y Anonimizador Local de Documentos")
        # Tamaño inicial: 1200x900 (el tema sv-ttk usa controles más altos), sin pasarse de la pantalla
        win_w = min(1200, self.root.winfo_screenwidth() - 40)
        win_h = min(900, self.root.winfo_screenheight() - 80)
        self.root.minsize(900, 600)

        # Centrar ventana en pantalla; en portátiles con escalado (p. ej. 1280x720 lógicos) maximizar
        self._center_window(self.root, win_w, win_h)
        if self.root.winfo_screenheight() < 900:
            self.root.state("zoomed")

        # Cargar favicon e iconos de la aplicación
        self.logo_header_img: Optional[tk.PhotoImage] = None
        self.logo_about_img: Optional[tk.PhotoImage] = None
        self.logo_icon_img: Optional[tk.PhotoImage] = None
        self._load_app_icons()

        # Estado del tema visual (Claro / Oscuro)
        self.dark_mode = False

        # Estado interno de la app
        self.file_paths: List[str] = []
        self.file_formats: Dict[str, str] = {}
        self.rule_vars: Dict[str, tk.BooleanVar] = {}
        self.clean_mode_var = tk.StringVar(value="replace")  # 'replace', 'pseudonym', 'delete'
        self.custom_mask_var = tk.StringVar(value="")
        self.output_mode_var = tk.StringVar(value="new_folder")
        default_out = os.path.join(os.getcwd(), "documentos_anonimizados")
        self.output_dir_var = tk.StringVar(value=default_out)
        self.make_backup_var = tk.BooleanVar(value=True)
        self.generate_audit_var = tk.BooleanVar(value=True)
        self.export_pseudonyms_var = tk.BooleanVar(value=False)
        self.geo_zones: List[str] = list(GEO_ZONES)
        self.is_processing = False
        self.last_audit_report_path: Optional[str] = None

        self.sanitizer = MarkdownSanitizer()

        # Construir Interfaz
        self._build_ui()

        # Configurar estilos de tema (Claro por defecto)
        self._apply_theme()

        # Habilitar Drag & Drop nativo en Windows
        self._setup_drag_and_drop()

        # Cargar configuración guardada
        self._load_config()

        # Atajos de teclado globales
        self._bind_shortcuts()

        # Guardar configuración al salir
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _center_window(self, win: tk.Tk | tk.Toplevel, w: int, h: int):
        win.update_idletasks()
        sw = win.winfo_screenwidth()
        sh = win.winfo_screenheight()
        x = max(0, int((sw - w) / 2))
        y = max(0, int((sh - h) / 2) - 25)
        win.geometry(f"{w}x{h}+{x}+{y}")

    def _load_app_icons(self):
        """Carga el icono y favicon del logo de la foca."""
        ico_path = os.path.join(ASSETS_DIR, "foca-logo.ico")
        png_64 = os.path.join(ASSETS_DIR, "foca-logo-64.png")
        png_48 = os.path.join(ASSETS_DIR, "foca-logo-48.png")
        png_128 = os.path.join(ASSETS_DIR, "foca-logo-128.png")

        if os.path.exists(ico_path):
            try:
                self.root.iconbitmap(ico_path)
            except Exception:
                pass

        icon_source = png_64 if os.path.exists(png_64) else png_48
        if os.path.exists(icon_source):
            try:
                self.logo_icon_img = tk.PhotoImage(file=icon_source)
                self.root.iconphoto(True, self.logo_icon_img)
            except Exception:
                pass

        if os.path.exists(png_48):
            try:
                self.logo_header_img = tk.PhotoImage(file=png_48)
            except Exception:
                pass
        elif os.path.exists(png_64):
            try:
                self.logo_header_img = tk.PhotoImage(file=png_64)
            except Exception:
                pass

        if os.path.exists(png_128):
            try:
                self.logo_about_img = tk.PhotoImage(file=png_128)
            except Exception:
                pass

    def _setup_drag_and_drop(self):
        """Configura el arrastrar y soltar (Drag & Drop) nativo de Windows."""
        if HAS_WINDND:
            try:
                def _on_drop(files):
                    decoded_files = []
                    for f in files:
                        if isinstance(f, bytes):
                            f = f.decode("utf-8", errors="replace")
                        decoded_files.append(os.path.normpath(f))
                    self._process_incoming_files_list(decoded_files)

                windnd.hook_dropfiles(self.root, func=_on_drop, force_unicode=True)
            except Exception:
                pass

    def _apply_theme(self):
        """Aplica el tema visual: Sun Valley (sv-ttk) si está instalado, si no la paleta 'clam' propia."""
        if HAS_SVTTK:
            self._apply_svttk_theme()
            return
        self.style = ttk.Style()
        self.style.theme_use("clam")

        if self.dark_mode:
            bg_main = "#0f172a"       # Slate 900
            bg_card = "#1e293b"       # Slate 800
            fg_main = "#f8fafc"       # Slate 50
            fg_sub = "#94a3b8"        # Slate 400
            border_c = "#334155"      # Slate 700
            btn_bg = "#334155"
            btn_fg = "#f8fafc"
            tree_bg = "#1e293b"
            tree_fg = "#f8fafc"
            head_bg = "#030712"
            self.btn_theme.config(text="☀️ Modo Claro", bg="#334155", fg="#f8fafc")
        else:
            bg_main = "#f1f5f9"       # Slate 100
            bg_card = "#ffffff"       # Blanco
            fg_main = "#0f172a"       # Slate 900
            fg_sub = "#475569"        # Slate 600
            border_c = "#cbd5e1"      # Slate 300
            btn_bg = "#e2e8f0"
            btn_fg = "#0f172a"
            tree_bg = "#ffffff"
            tree_fg = "#0f172a"
            head_bg = "#0b192c"
            self.btn_theme.config(text="🌙 Modo Oscuro", bg="#1e293b", fg="#f8fafc")

        self.root.configure(bg=bg_main)
        self.main_paned.configure(style="TPanedwindow")

        # TTK Styles
        self.style.configure("TFrame", background=bg_main)
        self.style.configure("TLabelframe", background=bg_main, font=("Segoe UI", 10, "bold"))
        self.style.configure("TLabelframe.Label", background=bg_main, foreground=fg_main)
        self.style.configure("TLabel", background=bg_main, font=("Segoe UI", 9), foreground=fg_main)

        self.style.configure("TCheckbutton", background=bg_main, foreground=fg_main, font=("Segoe UI", 9))
        self.style.configure("TRadiobutton", background=bg_main, foreground=fg_main, font=("Segoe UI", 9))

        self.style.configure(
            "TButton",
            font=("Segoe UI", 9),
            padding=(6, 4),
            background=btn_bg,
            foreground=btn_fg
        )
        self.style.map("TButton", background=[("active", "#0284c7" if self.dark_mode else "#cbd5e1")])

        self.style.configure(
            "Primary.TButton",
            font=("Segoe UI", 10, "bold"),
            padding=(10, 6),
            background="#0284c7",
            foreground="#ffffff"
        )
        self.style.map("Primary.TButton", background=[("active", "#0369a1"), ("disabled", "#64748b")])

        self.style.configure(
            "Secondary.TButton",
            font=("Segoe UI", 9, "bold"),
            padding=(8, 5),
            background="#334155" if not self.dark_mode else "#475569",
            foreground="#ffffff"
        )

        self.style.configure(
            "RuleSelection.TButton",
            font=("Segoe UI", 8),
            padding=(4, 2),
            background="#1e293b" if self.dark_mode else "#e0f2fe",
            foreground="#38bdf8" if self.dark_mode else "#0369a1"
        )

        self.style.configure(
            "Treeview",
            font=("Segoe UI", 9),
            rowheight=24,
            background=tree_bg,
            foreground=tree_fg,
            fieldbackground=tree_bg
        )
        self.style.configure(
            "Treeview.Heading",
            font=("Segoe UI", 9, "bold"),
            background="#334155" if self.dark_mode else "#e2e8f0",
            foreground="#ffffff" if self.dark_mode else "#1e293b"
        )
        self.style.map("Treeview", background=[("selected", "#0284c7")], foreground=[("selected", "#ffffff")])

        # Actualizar widgets de tkinter estándar
        self.bottom_frame.configure(bg=bg_card if self.dark_mode else "#e2e8f0")
        self.action_row.configure(bg=bg_card if self.dark_mode else "#e2e8f0")
        self.status_lbl.configure(
            bg=bg_card if self.dark_mode else "#e2e8f0",
            fg=fg_main
        )
        self.rules_canvas.configure(bg=bg_main)

    def _apply_svttk_theme(self):
        sv_ttk.set_theme("dark" if self.dark_mode else "light")
        self.style = ttk.Style()
        # Los estilos propios heredan el aspecto de los botones Sun Valley
        for name, base in (("Primary.TButton", "Accent.TButton"),
                           ("Secondary.TButton", "TButton"),
                           ("RuleSelection.TButton", "TButton")):
            self.style.layout(name, self.style.layout(base))
            self.style.configure(name, **(self.style.configure(base) or {}))
            self.style.map(name, **self.style.map(base))
        self.style.configure("Primary.TButton", font=("Segoe UI", 10, "bold"), padding=(14, 6))
        self.style.configure("RuleSelection.TButton", padding=(6, 1))
        self.style.configure("Treeview", rowheight=28)

        bg = "#1c1c1c" if self.dark_mode else "#fafafa"   # fondo de sv-ttk
        bar = "#2b2b2b" if self.dark_mode else "#ececec"
        fg = "#fafafa" if self.dark_mode else "#1c1c1c"
        self.root.configure(bg=bg)
        self.rules_canvas.configure(bg=bg)
        self.bottom_frame.configure(bg=bar)
        self.action_row.configure(bg=bar)
        self.status_lbl.configure(bg=bar, fg=fg)
        self.btn_theme.config(text="☀️ Modo Claro" if self.dark_mode else "🌙 Modo Oscuro")

    def _toggle_theme(self):
        self.dark_mode = not self.dark_mode
        self._apply_theme()

    def _build_ui(self):
        # =========================================================================
        # 1. HEADER CON LOGO DE LA FOCA, BRANDING Y SELECTOR DE TEMA
        # =========================================================================
        self.header_frame = tk.Frame(self.root, bg="#0b192c", padx=16, pady=10)
        self.header_frame.pack(fill=tk.X)

        header_content = tk.Frame(self.header_frame, bg="#0b192c")
        header_content.pack(fill=tk.X)

        brand_left = tk.Frame(header_content, bg="#0b192c")
        brand_left.pack(side=tk.LEFT, fill=tk.Y)

        if self.logo_header_img:
            logo_lbl = tk.Label(brand_left, image=self.logo_header_img, bg="#0b192c")
            logo_lbl.pack(side=tk.LEFT, padx=(0, 12))

        titles_box = tk.Frame(brand_left, bg="#0b192c")
        titles_box.pack(side=tk.LEFT, anchor="w")

        title_row = tk.Frame(titles_box, bg="#0b192c")
        title_row.pack(anchor="w")

        main_title = tk.Label(
            title_row,
            text="FOCA",
            font=("Segoe UI", 16, "bold"),
            fg="#38bdf8",
            bg="#0b192c",
        )
        main_title.pack(side=tk.LEFT)

        version_badge = tk.Label(
            title_row,
            text=f"v{APP_VERSION}",
            font=("Segoe UI", 8, "bold"),
            fg="#0b192c",
            bg="#38bdf8",
            padx=5,
            pady=1
        )
        version_badge.pack(side=tk.LEFT, padx=(6, 8))

        privacy_badge = tk.Label(
            title_row,
            text="🛡️ 100% OFFLINE & LOCAL",
            font=("Segoe UI", 8, "bold"),
            fg="#4ade80",
            bg="#132f4c",
            padx=6,
            pady=1
        )
        privacy_badge.pack(side=tk.LEFT)

        format_badge = tk.Label(
            title_row,
            text="📄 MD • DOCX • PDF • TXT",
            font=("Segoe UI", 8, "bold"),
            fg="#fcd34d",
            bg="#1e293b",
            padx=6,
            pady=1
        )
        format_badge.pack(side=tk.LEFT, padx=(6, 0))

        sub_title = tk.Label(
            titles_box,
            text="Limpiador, Anonimizador y Sanitizador Inteligente de Documentos",
            font=("Segoe UI", 9),
            fg="#94a3b8",
            bg="#0b192c",
        )
        sub_title.pack(anchor="w", pady=(1, 0))

        # Contenedor derecho: Acciones del header
        header_actions = tk.Frame(header_content, bg="#0b192c")
        header_actions.pack(side=tk.RIGHT, anchor="e", pady=4)

        self.btn_theme = tk.Button(
            header_actions,
            text="🌙 Modo Oscuro",
            font=("Segoe UI", 8, "bold"),
            bg="#1e293b",
            fg="#f8fafc",
            activebackground="#334155",
            activeforeground="#ffffff",
            bd=0,
            padx=10,
            pady=4,
            cursor="hand2",
            command=self._toggle_theme,
        )
        self.btn_theme.pack(side=tk.RIGHT, padx=4)

        btn_about = tk.Button(
            header_actions,
            text="🦭 Acerca de",
            font=("Segoe UI", 8, "bold"),
            bg="#1e293b",
            fg="#f8fafc",
            activebackground="#334155",
            activeforeground="#ffffff",
            bd=0,
            padx=10,
            pady=4,
            cursor="hand2",
            command=self._show_about_dialog,
        )
        btn_about.pack(side=tk.RIGHT, padx=4)

        # =========================================================================
        # 2. CONTENEDOR PRINCIPAL DIVIDIDO
        # =========================================================================
        self.main_paned = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        self.main_paned.pack(fill=tk.BOTH, expand=True, padx=12, pady=10)

        left_frame = ttk.Frame(self.main_paned)
        right_frame = ttk.Frame(self.main_paned)
        self.main_paned.add(left_frame, weight=3)
        self.main_paned.add(right_frame, weight=2)

        # =========================================================================
        # COLUMNA IZQUIERDA: ARCHIVOS Y DESTINO
        # =========================================================================
        files_group = ttk.LabelFrame(left_frame, text=" 1. Documentos a Procesar (Arrastra y suelta archivos aquí) ")
        files_group.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)

        btn_row = ttk.Frame(files_group)
        btn_row.pack(fill=tk.X, padx=8, pady=6)

        ttk.Button(btn_row, text="➕ Añadir Archivos", command=self._add_files).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_row, text="📁 Añadir Carpeta", command=self._add_folder).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_row, text="📋 Pegar Rutas (Ctrl+V)", command=self._paste_paths).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_row, text="🗑️ Limpiar", command=self._clear_files).pack(side=tk.RIGHT, padx=2)

        # Treeview de archivos
        tree_frame = ttk.Frame(files_group)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 6))

        columns = ("format", "name", "size", "changes", "status")
        self.file_tree = ttk.Treeview(tree_frame, columns=columns, show="headings", selectmode="extended", height=4)
        self.file_tree.heading("format", text="Tipo", anchor="center")
        self.file_tree.heading("name", text="Archivo / Ruta", anchor="w")
        self.file_tree.heading("size", text="Tamaño", anchor="center")
        self.file_tree.heading("changes", text="Coincidencias", anchor="center")
        self.file_tree.heading("status", text="Estado", anchor="center")

        self.file_tree.column("format", width=55, anchor="center")
        self.file_tree.column("name", width=310, anchor="w")
        self.file_tree.column("size", width=65, anchor="center")
        self.file_tree.column("changes", width=95, anchor="center")
        self.file_tree.column("status", width=90, anchor="center")

        tree_scroll_y = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self.file_tree.yview)
        tree_scroll_x = ttk.Scrollbar(tree_frame, orient=tk.HORIZONTAL, command=self.file_tree.xview)
        self.file_tree.configure(yscrollcommand=tree_scroll_y.set, xscrollcommand=tree_scroll_x.set)

        self.file_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        tree_scroll_y.pack(side=tk.RIGHT, fill=tk.Y)
        tree_scroll_x.pack(side=tk.BOTTOM, fill=tk.X)

        self.file_tree.bind("<Double-1>", lambda e: self._show_preview())
        self.file_tree.bind("<Return>", lambda e: self._show_preview())
        self.file_tree.bind("<Delete>", lambda e: self._remove_selected_files())
        self._build_treeview_context_menu()

        tip_txt = "💡 Soporta .md, .txt, .docx y .pdf. Haz doble clic o pulsa '👁️ Vista Previa' para comparar el antes y después."
        ttk.Label(files_group, text=tip_txt, font=("Segoe UI", 8), foreground="#64748b").pack(anchor="w", padx=8, pady=(0, 6))

        # 2. Destino de los Archivos
        dest_group = ttk.LabelFrame(left_frame, text=" 2. Destino de Guardado y Auditoría ")
        dest_group.pack(fill=tk.X, padx=4, pady=6)

        r1 = ttk.Radiobutton(
            dest_group,
            text="Guardar en nueva carpeta (Recomendado - Conserva originales):",
            variable=self.output_mode_var,
            value="new_folder",
            command=self._on_dest_mode_change,
        )
        r1.pack(anchor="w", padx=8, pady=(6, 2))

        dir_sel_row = ttk.Frame(dest_group)
        dir_sel_row.pack(fill=tk.X, padx=26, pady=2)
        self.txt_out_dir = ttk.Entry(dir_sel_row, textvariable=self.output_dir_var)
        self.txt_out_dir.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.btn_browse_dir = ttk.Button(dir_sel_row, text="Explorar...", command=self._browse_output_dir)
        self.btn_browse_dir.pack(side=tk.LEFT, padx=(4, 2))
        self.btn_open_out_dir = ttk.Button(dir_sel_row, text="📂 Abrir", command=self._open_output_dir)
        self.btn_open_out_dir.pack(side=tk.LEFT, padx=(2, 0))

        r2 = ttk.Radiobutton(
            dest_group,
            text="Sobrescribir archivos originales directamente",
            variable=self.output_mode_var,
            value="overwrite",
            command=self._on_dest_mode_change,
        )
        r2.pack(anchor="w", padx=8, pady=(6, 2))

        self.chk_backup = ttk.Checkbutton(
            dest_group,
            text="Crear copia de seguridad automática (.bak) antes de sobrescribir",
            variable=self.make_backup_var,
        )
        self.chk_backup.pack(anchor="w", padx=26, pady=(0, 4))

        # Opciones de Certificado RGPD
        self.chk_audit = ttk.Checkbutton(
            dest_group,
            text="📜 Generar Certificado de Auditoría SHA-256 (RGPD / LOPD)",
            variable=self.generate_audit_var,
        )
        self.chk_audit.pack(anchor="w", padx=8, pady=(4, 8))

        # =========================================================================
        # COLUMNA DERECHA: REGLAS Y MODO DE ANONIMIZACIÓN
        # =========================================================================
        rules_group = ttk.LabelFrame(right_frame, text=" 3. Reglas de Detección y Anonimización ")
        rules_group.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)

        rule_actions = ttk.Frame(rules_group)
        rule_actions.pack(fill=tk.X, padx=6, pady=(4, 2))
        ttk.Button(rule_actions, text="✓ Todas", style="RuleSelection.TButton", command=self._select_all_rules).pack(side=tk.RIGHT, padx=1)
        ttk.Button(rule_actions, text="✗ Ninguna", style="RuleSelection.TButton", command=self._deselect_all_rules).pack(side=tk.RIGHT, padx=1)

        self.rules_canvas = tk.Canvas(rules_group, highlightthickness=0, height=100)
        rules_scrollbar = ttk.Scrollbar(rules_group, orient="vertical", command=self.rules_canvas.yview)
        self.rules_scroll_frame = ttk.Frame(self.rules_canvas)

        self.rules_scroll_frame.bind(
            "<Configure>",
            lambda e: self.rules_canvas.configure(scrollregion=self.rules_canvas.bbox("all"))
        )

        self.rules_canvas.create_window((0, 0), window=self.rules_scroll_frame, anchor="nw")
        self.rules_canvas.configure(yscrollcommand=rules_scrollbar.set)

        def _on_mousewheel(event):
            self.rules_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
        self.rules_canvas.bind_all("<MouseWheel>", lambda event: _on_mousewheel(event) if str(self.root.focus_get()).startswith(str(self.rules_canvas)) else None)

        self.rules_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 0), pady=4)
        rules_scrollbar.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 4), pady=4)

        for rule_id in self.sanitizer.RULE_ORDER:
            rule = self.sanitizer.rules[rule_id]
            var = tk.BooleanVar(value=rule.enabled)
            self.rule_vars[rule_id] = var

            rule_card = ttk.Frame(self.rules_scroll_frame, padding=(2, 2))
            rule_card.pack(fill=tk.X, padx=4, anchor="w")

            chk = ttk.Checkbutton(
                rule_card,
                text=f"{rule.name}",
                variable=var,
            )
            chk.pack(anchor="w")

            desc_lbl = ttk.Label(
                rule_card,
                text=f"   ℹ️ {rule.description}",
                font=("Segoe UI", 8),
                foreground="#64748b",
                wraplength=370
            )
            desc_lbl.pack(anchor="w")

            if rule_id == "geo_zones":
                self.btn_geo_zones = ttk.Button(rule_card, command=self._edit_geo_zones)
                self.btn_geo_zones.pack(anchor="w", padx=18, pady=(2, 0))
                self._refresh_geo_button()

        # 4. Modo de Limpieza y Seudonimización
        mode_group = ttk.LabelFrame(right_frame, text=" 4. Modo de Anonimización ")
        mode_group.pack(fill=tk.X, padx=4, pady=4)

        ttk.Radiobutton(
            mode_group,
            text="🏷️ Sustituir por etiquetas de tipo (ej. [EMAIL_ELIMINADO], [DNI_ELIMINADO])",
            variable=self.clean_mode_var,
            value="replace",
        ).pack(anchor="w", padx=8, pady=2)

        ttk.Radiobutton(
            mode_group,
            text="🎭 Seudonimización Consistente (ej. [PERSONA_1], [PERSONA_2], conserva narrativa)",
            variable=self.clean_mode_var,
            value="pseudonym",
        ).pack(anchor="w", padx=8, pady=2)

        pseudo_box = ttk.Frame(mode_group)
        pseudo_box.pack(fill=tk.X, padx=26, pady=(0, 2))
        ttk.Checkbutton(
            pseudo_box,
            text="Exportar la tabla de correspondencias JSON en una carpeta aparte",
            variable=self.export_pseudonyms_var,
        ).pack(anchor="w")

        ttk.Radiobutton(
            mode_group,
            text="🗑️ Eliminar totalmente el dato sensible (borrado completo)",
            variable=self.clean_mode_var,
            value="delete",
        ).pack(anchor="w", padx=8, pady=2)

        mask_box = ttk.Frame(mode_group)
        mask_box.pack(fill=tk.X, padx=8, pady=(4, 6))

        ttk.Label(mask_box, text="Máscara única (opcional):").pack(side=tk.LEFT)
        self.entry_mask = ttk.Entry(mask_box, textvariable=self.custom_mask_var, width=14)
        self.entry_mask.pack(side=tk.LEFT, padx=4)

        for chip_text in ["[REDACTADO]", "[CONFIDENCIAL]", "████████"]:
            btn_chip = tk.Button(
                mask_box,
                text=chip_text,
                font=("Segoe UI", 7),
                bg="#e2e8f0",
                fg="#1e293b",
                bd=0,
                padx=4,
                pady=1,
                cursor="hand2",
                command=lambda ct=chip_text: self.custom_mask_var.set(ct)
            )
            btn_chip.pack(side=tk.LEFT, padx=2)

        # 5. Palabras / Términos personalizados
        custom_group = ttk.LabelFrame(right_frame, text=" 5. Términos o Nombres Específicos (Opcional) ")
        custom_group.pack(fill=tk.X, padx=4, pady=4)

        ttk.Label(
            custom_group,
            text="Escribe palabras, proyectos o nombres clave a borrar (separados por comas):",
            font=("Segoe UI", 8),
            foreground="#64748b"
        ).pack(anchor="w", padx=8, pady=(2, 1))

        self.txt_custom_words = ttk.Entry(custom_group)
        self.txt_custom_words.pack(fill=tk.X, padx=8, pady=(0, 6))

        # =========================================================================
        # 3. BARRA INFERIOR: ESTADO, PROGRESO Y BOTONES PRINCIPALES
        # =========================================================================
        self.bottom_frame = tk.Frame(self.root, bg="#e2e8f0", padx=14, pady=10)
        # before=main_paned: la barra de acciones nunca queda fuera aunque falte alto
        self.bottom_frame.pack(fill=tk.X, side=tk.BOTTOM, before=self.main_paned)

        self.progress_bar = ttk.Progressbar(self.bottom_frame, mode="determinate")
        self.progress_bar.pack(fill=tk.X, pady=(0, 6))

        self.action_row = tk.Frame(self.bottom_frame, bg="#e2e8f0")
        self.action_row.pack(fill=tk.X)

        self.status_lbl = tk.Label(
            self.action_row,
            text="Listo. Añade o arrastra archivos para comenzar.",
            font=("Segoe UI", 9),
            bg="#e2e8f0",
            fg="#1e293b"
        )
        self.status_lbl.pack(side=tk.LEFT)

        self.btn_preview = ttk.Button(
            self.action_row,
            text="👁️ Vista Previa (Diff)",
            style="Secondary.TButton",
            command=self._show_preview
        )
        self.btn_preview.pack(side=tk.RIGHT, padx=4)

        self.btn_process = ttk.Button(
            self.action_row,
            text="🚀 PROCESAR DOCUMENTOS",
            style="Primary.TButton",
            command=self._start_processing_thread,
        )
        self.btn_process.pack(side=tk.RIGHT, padx=4)

    def _build_treeview_context_menu(self):
        self.tree_menu = tk.Menu(self.root, tearoff=0)
        self.tree_menu.add_command(label="👁️ Vista Previa Detallada", command=self._show_preview)
        self.tree_menu.add_separator()
        self.tree_menu.add_command(label="📂 Abrir Carpeta Contenedora", command=self._open_selected_file_folder)
        self.tree_menu.add_command(label="📝 Abrir con Editor Predeterminado", command=self._open_selected_file_in_editor)
        self.tree_menu.add_separator()
        self.tree_menu.add_command(label="❌ Quitar de la Lista", command=self._remove_selected_files)

        def _popup_menu(event):
            item = self.file_tree.identify_row(event.y)
            if item:
                if item not in self.file_tree.selection():
                    self.file_tree.selection_set(item)
                self.tree_menu.post(event.x_root, event.y_root)

        self.file_tree.bind("<Button-3>", _popup_menu)

    def _bind_shortcuts(self):
        self.root.bind("<Control-o>", lambda e: self._add_files())
        self.root.bind("<Control-O>", lambda e: self._add_files())
        self.root.bind("<Control-v>", lambda e: self._paste_paths())
        self.root.bind("<Control-V>", lambda e: self._paste_paths())
        self.root.bind("<Control-l>", lambda e: self._clear_files())
        self.root.bind("<Control-L>", lambda e: self._clear_files())
        self.root.bind("<Control-p>", lambda e: self._show_preview())
        self.root.bind("<Control-P>", lambda e: self._show_preview())
        self.root.bind("<F1>", lambda e: self._show_about_dialog())
        self.root.bind("<Control-Return>", lambda e: self._start_processing_thread())

    def _select_all_rules(self):
        for var in self.rule_vars.values():
            var.set(True)
        self._update_status_stats()

    def _deselect_all_rules(self):
        for var in self.rule_vars.values():
            var.set(False)
        self._update_status_stats()

    def _update_status_stats(self):
        active_count = sum(1 for v in self.rule_vars.values() if v.get())
        total_files = len(self.file_paths)
        if not self.is_processing:
            self.status_lbl.config(
                text=f"{total_files} documento(s) cargado(s) | {active_count}/{len(self.rule_vars)} reglas activas"
            )

    # =========================================================================
    # GESTIÓN Y ADICIÓN DE ARCHIVOS
    # =========================================================================
    def _process_incoming_files_list(self, file_list: List[str]):
        """Procesa una lista de rutas (procedente de explorador, drag & drop o portapapeles)."""
        added = 0
        for target in file_list:
            target = os.path.normpath(target)
            if os.path.isfile(target):
                if file_handlers.is_supported_file(target) and target not in self.file_paths:
                    self.file_paths.append(target)
                    ext = os.path.splitext(target)[1].upper().replace(".", "")
                    size_kb = f"{max(1, os.path.getsize(target) // 1024)} KB"
                    self.file_tree.insert("", tk.END, iid=target, values=(ext, target, size_kb, "-", "Pendiente"))
                    added += 1
            elif os.path.isdir(target):
                for root_dir, subdirs, files in os.walk(target):
                    subdirs.sort()
                    for f in sorted(files):
                        full_p = os.path.normpath(os.path.join(root_dir, f))
                        if (file_handlers.is_supported_file(full_p)
                                and not file_handlers.is_generated_output(f)
                                and full_p not in self.file_paths):
                            self.file_paths.append(full_p)
                            ext = os.path.splitext(full_p)[1].upper().replace(".", "")
                            size_kb = f"{max(1, os.path.getsize(full_p) // 1024)} KB"
                            self.file_tree.insert("", tk.END, iid=full_p, values=(ext, full_p, size_kb, "-", "Pendiente"))
                            added += 1
        if added > 0:
            self._update_status_stats()

    def _add_files(self):
        files = filedialog.askopenfilenames(
            title="Seleccionar Documentos",
            filetypes=[
                ("Documentos compatibles", "*.md;*.markdown;*.txt;*.docx;*.pdf;*.log;*.csv;*.json"),
                ("Archivos Markdown (*.md)", "*.md;*.markdown"),
                ("Documentos Word (*.docx)", "*.docx"),
                ("Archivos PDF (*.pdf)", "*.pdf"),
                ("Archivos de Texto (*.txt, *.log)", "*.txt;*.log"),
                ("Todos los archivos", "*.*")
            ],
        )
        if files:
            self._process_incoming_files_list(list(files))

    def _add_folder(self):
        folder = filedialog.askdirectory(title="Seleccionar Carpeta con Documentos")
        if folder:
            self._process_incoming_files_list([folder])

    def _paste_paths(self):
        try:
            clipboard_text = self.root.clipboard_get()
        except Exception:
            return
        lines = [line.strip().strip('"\'') for line in clipboard_text.splitlines() if line.strip()]
        self._process_incoming_files_list(lines)

    def _remove_selected_files(self):
        selected = self.file_tree.selection()
        for item in selected:
            if item in self.file_paths:
                self.file_paths.remove(item)
            self.file_tree.delete(item)
        self._update_status_stats()

    def _clear_files(self):
        self.file_paths.clear()
        for item in self.file_tree.get_children():
            self.file_tree.delete(item)
        self.progress_bar["value"] = 0
        self._update_status_stats()

    def _open_selected_file_folder(self):
        selected = self.file_tree.selection()
        if not selected:
            return
        fpath = selected[0]
        folder = os.path.dirname(fpath)
        if os.path.exists(folder):
            if os.name == "nt":
                subprocess.Popen(f'explorer /select,"{fpath}"')
            else:
                subprocess.Popen(["xdg-open", folder])

    def _open_selected_file_in_editor(self):
        selected = self.file_tree.selection()
        if not selected:
            return
        fpath = selected[0]
        if os.path.exists(fpath):
            if os.name == "nt":
                os.startfile(fpath)
            else:
                subprocess.Popen(["xdg-open", fpath])

    # =========================================================================
    # DESTINO DE GUARDADO
    # =========================================================================
    def _on_dest_mode_change(self):
        is_new_folder = (self.output_mode_var.get() == "new_folder")
        if is_new_folder:
            self.txt_out_dir.configure(state=tk.NORMAL)
            self.btn_browse_dir.configure(state=tk.NORMAL)
            self.btn_open_out_dir.configure(state=tk.NORMAL)
            self.chk_backup.configure(state=tk.DISABLED)
        else:
            self.txt_out_dir.configure(state=tk.DISABLED)
            self.btn_browse_dir.configure(state=tk.DISABLED)
            self.btn_open_out_dir.configure(state=tk.DISABLED)
            self.chk_backup.configure(state=tk.NORMAL)

    def _browse_output_dir(self):
        dir_selected = filedialog.askdirectory(title="Seleccionar Carpeta de Salida")
        if dir_selected:
            self.output_dir_var.set(os.path.normpath(dir_selected))

    def _open_output_dir(self):
        out_dir = self.output_dir_var.get().strip()
        if not out_dir:
            out_dir = os.path.join(os.getcwd(), "documentos_anonimizados")
        try:
            os.makedirs(out_dir, exist_ok=True)
            if os.name == "nt":
                os.startfile(out_dir)
            else:
                subprocess.Popen(["xdg-open", out_dir])
        except Exception as e:
            messagebox.showerror("Error al abrir carpeta", str(e))

    def _refresh_geo_button(self):
        self.btn_geo_zones.config(text=f"✏️ Editar zonas ({len(self.geo_zones)})")

    def _edit_geo_zones(self):
        """Ventana para editar la lista de zonas geográficas (una por línea)."""
        win = tk.Toplevel(self.root)
        win.title("Zonas geográficas a anonimizar")
        win.transient(self.root)
        win.grab_set()
        self._center_window(win, 420, 520)
        if self.logo_icon_img:
            win.iconphoto(False, self.logo_icon_img)

        frame = ttk.Frame(win, padding=12)
        frame.pack(fill=tk.BOTH, expand=True)
        ttk.Label(
            frame,
            text="Una zona por línea. Se ignoran mayúsculas y tildes;\nespacios y guiones son intercambiables.",
        ).pack(anchor="w", pady=(0, 6))

        txt_frame = ttk.Frame(frame)
        txt_frame.pack(fill=tk.BOTH, expand=True)
        txt = tk.Text(txt_frame, wrap=tk.NONE, font=("Segoe UI", 10), undo=True)
        scroll = ttk.Scrollbar(txt_frame, orient=tk.VERTICAL, command=txt.yview)
        txt.configure(yscrollcommand=scroll.set)
        txt.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        txt.insert("1.0", "\n".join(self.geo_zones))

        def _restore():
            txt.delete("1.0", tk.END)
            txt.insert("1.0", "\n".join(GEO_ZONES))

        def _save():
            self.geo_zones = [z.strip() for z in txt.get("1.0", tk.END).splitlines() if z.strip()]
            self._refresh_geo_button()
            self._save_config()
            win.destroy()

        btns = ttk.Frame(frame)
        btns.pack(fill=tk.X, pady=(8, 0))
        ttk.Button(btns, text="Restaurar lista completa", command=_restore).pack(side=tk.LEFT)
        ttk.Button(btns, text="Guardar", style="Primary.TButton", command=_save).pack(side=tk.RIGHT)
        ttk.Button(btns, text="Cancelar", command=win.destroy).pack(side=tk.RIGHT, padx=6)

    def _configure_sanitizer_from_ui(self) -> MarkdownSanitizer:
        mode = self.clean_mode_var.get()
        mask = self.custom_mask_var.get().strip() or None
        san = MarkdownSanitizer(mode=mode, mask_tag=mask, consistent_pseudonyms=(mode == "pseudonym"))

        for rule_id, var in self.rule_vars.items():
            san.set_rule_enabled(rule_id, var.get())

        custom_text = self.txt_custom_words.get().strip()
        if custom_text:
            words = [w.strip() for w in custom_text.split(",") if w.strip()]
            san.set_custom_words(words)

        san.set_geo_zones(self.geo_zones)
        return san

    # =========================================================================
    # VISTA PREVIA DETALLADA (DIFF CON SCROLL SINCRONIZADO)
    # =========================================================================
    def _show_preview(self):
        selected_item = self.file_tree.selection()
        if not selected_item:
            if self.file_paths:
                selected_item = [self.file_paths[0]]
            else:
                messagebox.showwarning("Atención", "Por favor, añade o selecciona un archivo de la lista para previsualizar.")
                return

        file_path = selected_item[0]
        if not os.path.isfile(file_path):
            messagebox.showerror("Error", f"No se pudo encontrar el archivo:\n{file_path}")
            return

        try:
            content, doc_type = file_handlers.read_document_content(file_path)
        except Exception as e:
            messagebox.showerror("Error al leer archivo", f"No se pudo leer el archivo:\n{e}")
            return
        if not file_handlers.tiene_texto(content):
            messagebox.showwarning("Documento sin texto", file_handlers.AVISO_SIN_TEXTO)
            return

        san = self._configure_sanitizer_from_ui()
        preview_files = list(self.file_paths)
        if file_path not in preview_files:
            preview_files.append(file_path)
        preview_contents = []
        selected_index = 0
        for path in preview_files:
            if path == file_path:
                selected_index = len(preview_contents)
                preview_contents.append(content)
            else:
                try:
                    neighbor, _ = file_handlers.read_document_content(path)
                    if file_handlers.tiene_texto(neighbor):
                        preview_contents.append(neighbor)
                except (OSError, ValueError):
                    continue
        try:
            batch = san.sanitize_batch(preview_contents)
            res = batch.results[selected_index]
        except (OSError, ValueError) as e:
            messagebox.showerror("Error de anonimización", str(e))
            return

        prev_win = tk.Toplevel(self.root)
        prev_win.title(f"Vista Previa y Comparación: {os.path.basename(file_path)}")
        prev_win.geometry("1000x660")
        prev_win.minsize(820, 520)
        self._center_window(prev_win, 1000, 660)

        if self.logo_icon_img:
            prev_win.iconphoto(False, self.logo_icon_img)

        # Header de la vista previa
        prev_header = tk.Frame(prev_win, bg="#0f172a", padx=12, pady=10)
        prev_header.pack(fill=tk.X)

        title_prev_lbl = tk.Label(
            prev_header,
            text=f"📄 {os.path.basename(file_path)} [{doc_type.upper()}]",
            font=("Segoe UI", 11, "bold"),
            fg="#ffffff",
            bg="#0f172a"
        )
        title_prev_lbl.pack(anchor="w")

        info_prev_lbl = tk.Label(
            prev_header,
            text=f"Ruta: {file_path} | Modificaciones encontradas: {res.total_changes}",
            font=("Segoe UI", 8),
            fg="#94a3b8",
            bg="#0f172a"
        )
        info_prev_lbl.pack(anchor="w")

        # Chips de categorías
        if res.matches_count:
            chips_frame = tk.Frame(prev_win, bg="#e2e8f0", padx=10, pady=4)
            chips_frame.pack(fill=tk.X)
            tk.Label(chips_frame, text="Detecciones:", font=("Segoe UI", 8, "bold"), bg="#e2e8f0", fg="#334155").pack(side=tk.LEFT, padx=(0, 4))
            for cat_name, cnt in res.matches_count.items():
                chip = tk.Label(
                    chips_frame,
                    text=f"{cat_name}: {cnt}",
                    font=("Segoe UI", 8),
                    bg="#bae6fd",
                    fg="#0369a1",
                    padx=6,
                    pady=1
                )
                chip.pack(side=tk.LEFT, padx=2)

        # PanedWindow: Original vs Limpio
        diff_paned = ttk.PanedWindow(prev_win, orient=tk.HORIZONTAL)
        diff_paned.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        orig_frame = ttk.LabelFrame(diff_paned, text=" 📜 Contenido Original ")
        txt_orig = tk.Text(orig_frame, wrap=tk.NONE, font=("Consolas", 10), bg="#fff1f2", fg="#1e293b")
        txt_orig.insert("1.0", content)
        orig_scroll_y = ttk.Scrollbar(orig_frame, orient=tk.VERTICAL)
        orig_scroll_x = ttk.Scrollbar(orig_frame, orient=tk.HORIZONTAL, command=txt_orig.xview)
        txt_orig.configure(xscrollcommand=orig_scroll_x.set)

        txt_orig.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        orig_scroll_y.pack(side=tk.RIGHT, fill=tk.Y)
        orig_scroll_x.pack(side=tk.BOTTOM, fill=tk.X)
        diff_paned.add(orig_frame, weight=1)

        clean_frame = ttk.LabelFrame(diff_paned, text=" ✨ Resultado Anonimizado ")
        txt_clean = tk.Text(clean_frame, wrap=tk.NONE, font=("Consolas", 10), bg="#f0fdf4", fg="#1e293b")
        txt_clean.insert("1.0", res.cleaned_text)
        clean_scroll_y = ttk.Scrollbar(clean_frame, orient=tk.VERTICAL)
        clean_scroll_x = ttk.Scrollbar(clean_frame, orient=tk.HORIZONTAL, command=txt_clean.xview)
        txt_clean.configure(xscrollcommand=clean_scroll_x.set)

        txt_clean.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        clean_scroll_y.pack(side=tk.RIGHT, fill=tk.Y)
        clean_scroll_x.pack(side=tk.BOTTOM, fill=tk.X)
        diff_paned.add(clean_frame, weight=1)

        # Scroll sincronizado
        def _sync_scroll(*args):
            txt_orig.yview(*args)
            txt_clean.yview(*args)

        orig_scroll_y.config(command=_sync_scroll)
        clean_scroll_y.config(command=_sync_scroll)

        def _on_orig_yview(*args):
            orig_scroll_y.set(*args)
            clean_scroll_y.set(*args)
            txt_clean.yview_moveto(args[0])

        txt_orig.config(yscrollcommand=_on_orig_yview)

        def _on_clean_yview(*args):
            orig_scroll_y.set(*args)
            clean_scroll_y.set(*args)
            txt_orig.yview_moveto(args[0])

        txt_clean.config(yscrollcommand=_on_clean_yview)

        # Resaltado visual
        txt_orig.tag_configure("highlight_red", background="#fecdd3", foreground="#9f1239", font=("Consolas", 10, "bold"))
        txt_clean.tag_configure("highlight_green", background="#bbf7d0", foreground="#166534", font=("Consolas", 10, "bold"))

        for change in res.changes_log:
            if change.original:
                idx = "1.0"
                while True:
                    idx = txt_orig.search(change.original, idx, stopindex=tk.END)
                    if not idx:
                        break
                    end_idx = f"{idx}+{len(change.original)}c"
                    txt_orig.tag_add("highlight_red", idx, end_idx)
                    idx = end_idx

            if change.replacement:
                idx = "1.0"
                while True:
                    idx = txt_clean.search(change.replacement, idx, stopindex=tk.END)
                    if not idx:
                        break
                    end_idx = f"{idx}+{len(change.replacement)}c"
                    txt_clean.tag_add("highlight_green", idx, end_idx)
                    idx = end_idx

        txt_orig.config(state=tk.DISABLED)
        txt_clean.config(state=tk.DISABLED)

        # Barra inferior de la vista previa
        prev_bot_bar = tk.Frame(prev_win, bg="#e2e8f0", padx=10, pady=8)
        prev_bot_bar.pack(fill=tk.X, side=tk.BOTTOM)

        def _copy_clean_text():
            prev_win.clipboard_clear()
            prev_win.clipboard_append(res.cleaned_text)
            messagebox.showinfo("Copiado", "¡El texto limpio ha sido copiado al portapapeles!", parent=prev_win)

        def _save_single_file():
            if selected_index in batch.police_documents:
                suggested_name = file_handlers.acta_result_path(".", file_path,
                    res.path_contains_name(Path(file_path).stem), set()).name
            else:
                suggested_name = f"anonimizado_{os.path.basename(file_path)}.md"
            save_path = filedialog.asksaveasfilename(
                title="Guardar documento anonimizado como",
                initialfile=suggested_name,
                filetypes=[("Archivos Markdown", "*.md"), ("Archivos de texto", "*.txt"), ("Todos los archivos", "*.*")],
                parent=prev_win
            )
            if save_path:
                try:
                    file_handlers.save_sanitized_document(save_path, res.cleaned_text, doc_type)
                    messagebox.showinfo("Guardado", f"Documento guardado con éxito en:\n{save_path}", parent=prev_win)
                except Exception as ex:
                    messagebox.showerror("Error al guardar", str(ex), parent=prev_win)

        ttk.Button(prev_bot_bar, text="📋 Copiar Texto Limpio", command=_copy_clean_text).pack(side=tk.LEFT, padx=4)
        ttk.Button(prev_bot_bar, text="💾 Guardar Copia...", command=_save_single_file).pack(side=tk.LEFT, padx=4)
        ttk.Button(prev_bot_bar, text="Cerrar", command=prev_win.destroy).pack(side=tk.RIGHT, padx=4)

    # =========================================================================
    # PROCESAMIENTO POR LOTES Y AUDITORÍA
    # =========================================================================
    def _start_processing_thread(self):
        if not self.file_paths:
            messagebox.showwarning("Atención", "No hay archivos en la lista para procesar.\nAñade o arrastra documentos primero.")
            return

        active_rules = sum(1 for v in self.rule_vars.values() if v.get())
        if active_rules == 0 and not self.txt_custom_words.get().strip():
            messagebox.showwarning("Atención", "No has activado ninguna regla de anonimización.")
            return

        self.is_processing = True
        self.btn_process.config(state=tk.DISABLED)
        self.btn_preview.config(state=tk.DISABLED)
        threading.Thread(target=self._process_files, daemon=True).start()

    def _process_files(self):
        start_time = time.time()
        san = self._configure_sanitizer_from_ui()
        out_mode = self.output_mode_var.get()
        out_dir = self.output_dir_var.get().strip()
        make_backup = self.make_backup_var.get()
        generate_audit = self.generate_audit_var.get()
        export_pseudonyms = self.export_pseudonyms_var.get()

        if out_mode == "new_folder" and not os.path.exists(out_dir):
            try:
                os.makedirs(out_dir, exist_ok=True)
            except Exception as e:
                self.root.after(0, lambda: messagebox.showerror("Error al crear carpeta", str(e)))
                self.root.after(0, self._enable_buttons)
                return

        reporter = AuditReporter(mode=san.mode, mask=san.mask_tag) if generate_audit else None
        total_files = len(self.file_paths)
        total_redactions = 0
        summary_counts: Dict[str, int] = {}

        sin_texto: List[str] = []
        documents = []
        for file_path in self.file_paths:
            sha_original = calculate_sha256(file_path)  # antes de guardar: en modo sobrescribir se pierde
            try:
                content, doc_type = file_handlers.read_document_content(file_path)
                if not file_handlers.tiene_texto(content):
                    sin_texto.append(os.path.basename(file_path))
                    if reporter:
                        reporter.add_entry(file_path, "", sha_original, {}, 0, status="SIN TEXTO (no anonimizado)")
                    self.root.after(0, self._update_tree_item, file_path, "0", "⚠ Sin texto")
                    continue
                documents.append((file_path, sha_original, content, doc_type))
            except Exception as e:
                if reporter:
                    reporter.add_entry(file_path, "", sha_original, {}, 0, status=f"Error: {e}")
                self.root.after(0, self._update_tree_item, file_path, "Error", str(e)[:15])

        acta_report_paths = []
        try:
            batch = san.sanitize_batch([content for _, _, content, _ in documents])
            if batch.police_documents:
                folders = {Path(out_dir if out_mode == "new_folder" else Path(documents[i][0]).parent).resolve()
                           for i in batch.police_documents}
                if any(Path(path).resolve() == folder / "informe.md" for folder in folders for path in self.file_paths):
                    raise ValueError("informe.md está en la lista de entrada. Elige otra carpeta de salida para el lote.")
                file_handlers.save_acta_reports(batch, folders)
                acta_report_paths = [str(folder / "informe.md") for folder in sorted(folders)]
        except (OSError, ValueError) as e:
            self.root.after(0, messagebox.showerror, "Error de anonimización", str(e))
            self.root.after(0, self._enable_buttons)
            return

        used_paths = set()
        for idx, ((file_path, sha_original, _, doc_type), res) in enumerate(zip(documents, batch.results)):
            try:
                total_redactions += res.total_changes

                for k, v in res.matches_count.items():
                    summary_counts[k] = summary_counts.get(k, 0) + v

                # Determinar ruta destino
                if idx in batch.police_documents:
                    dest_file = file_handlers.acta_result_path(out_dir if out_mode == "new_folder" else Path(file_path).parent,
                         file_path, res.path_contains_name(Path(file_path).stem), used_paths)
                    file_handlers.write_atomic(dest_file, res.cleaned_text)
                    saved_path = str(dest_file)
                elif out_mode == "new_folder":
                    dest_file = file_handlers.result_path(out_dir, file_path,
                                                          res.path_contains_name(os.path.basename(file_path)))
                    saved_path = file_handlers.save_sanitized_document(dest_file, res.cleaned_text, doc_type)
                else:
                    if make_backup:
                        shutil.copy2(file_path, file_path + ".bak")
                    saved_path = file_handlers.save_sanitized_document(file_path, res.cleaned_text, doc_type)

                if reporter:
                    reporter.add_entry(file_path, saved_path, sha_original, res.matches_count,
                                       res.total_changes, status="OK",
                                       document_label=f"Documento {idx + 1}" if idx in batch.police_documents else None)

                status_text = "Completado"
                changes_text = f"{res.total_changes} cambios"
                self.root.after(0, self._update_tree_item, file_path, changes_text, status_text)

            except Exception as e:
                if reporter:
                    is_acta = idx in batch.police_documents
                    reporter.add_entry(file_path, "", sha_original, {}, 0,
                                       status="Error al guardar" if is_acta else f"Error: {e}",
                                       document_label=f"Documento {idx + 1}" if is_acta else None)
                self.root.after(0, self._update_tree_item, file_path, "Error", str(e)[:15])

            progress = int(((idx + 1) / total_files) * 100)
            self.root.after(0, self._update_progress, progress, f"Procesando {idx+1}/{total_files}...")

        # Generar Certificado de Auditoría SHA-256 si está marcado
        report_path = None
        if reporter:
            try:
                target_folder = out_dir if out_mode == "new_folder" else os.path.dirname(self.file_paths[0])
                ts_str = time.strftime("%Y%m%d_%H%M%S")
                report_path = os.path.join(target_folder, f"certificado_auditoria_foca_{ts_str}.md")
                reporter.save_report(report_path)
                self.last_audit_report_path = report_path
            except Exception:
                pass

        # Exportar tabla de seudónimos si está marcado
        if export_pseudonyms and san.pseudonym_map:
            try:
                target_folder = out_dir if out_mode == "new_folder" else os.path.dirname(self.file_paths[0])
                ts_str = time.strftime("%Y%m%d_%H%M%S")
                pseudo_path = file_handlers.pseudonym_export_path(target_folder, ts_str)
                san.export_pseudonyms_json(pseudo_path)
            except Exception:
                pass

        elapsed = round(time.time() - start_time, 2)
        self.root.after(
            0,
            self._finish_processing,
            total_files,
            total_redactions,
            summary_counts,
            out_mode,
            out_dir,
            elapsed,
            report_path,
            sin_texto,
            acta_report_paths,
        )

    def _update_tree_item(self, iid, changes, status):
        if self.file_tree.exists(iid):
            current_vals = self.file_tree.item(iid, "values")
            fmt_val = current_vals[0] if len(current_vals) > 0 else "DOC"
            size_val = current_vals[2] if len(current_vals) > 2 else "-"
            self.file_tree.item(iid, values=(fmt_val, iid, size_val, changes, status))

    def _update_progress(self, val, text):
        self.progress_bar["value"] = val
        self.status_lbl.config(text=text)

    def _enable_buttons(self):
        self.is_processing = False
        self.btn_process.config(state=tk.NORMAL)
        self.btn_preview.config(state=tk.NORMAL)

    def _finish_processing(self, total_files, total_redactions, summary_counts, out_mode, out_dir, elapsed,
                           report_path, sin_texto=(), acta_report_paths=()):
        self._enable_buttons()
        aviso = f" ⚠ {len(sin_texto)} sin texto (no anonimizados)." if sin_texto else ""
        self.status_lbl.config(text=f"✓ Proceso finalizado en {elapsed}s. Total: {total_redactions} datos anonimizados.{aviso}")
        self._show_completion_dialog(total_files, total_redactions, summary_counts, out_mode, out_dir,
                                     elapsed, report_path, sin_texto, acta_report_paths)

    def _show_completion_dialog(self, total_files, total_redactions, summary_counts, out_mode, out_dir, elapsed,
                                report_path, sin_texto=(), acta_report_paths=()):
        dlg = tk.Toplevel(self.root)
        dlg.title("Proceso terminado con avisos" if sin_texto else "¡Proceso Completado con Éxito!")
        dlg.geometry("540x460")
        dlg.minsize(500, 420)
        self._center_window(dlg, 540, 460)

        if self.logo_icon_img:
            dlg.iconphoto(False, self.logo_icon_img)

        m_head = tk.Frame(dlg, bg="#0b192c", padx=16, pady=12)
        m_head.pack(fill=tk.X)

        if self.logo_header_img:
            lbl_m_logo = tk.Label(m_head, image=self.logo_header_img, bg="#0b192c")
            lbl_m_logo.pack(side=tk.LEFT, padx=(0, 10))

        head_txt = tk.Frame(m_head, bg="#0b192c")
        head_txt.pack(side=tk.LEFT)
        tk.Label(head_txt, text="Anonimización con avisos" if sin_texto else "¡Anonimización Completada!", font=("Segoe UI", 12, "bold"), fg="#38bdf8", bg="#0b192c").pack(anchor="w")
        tk.Label(head_txt, text=f"{total_files} documento(s) procesados en {elapsed} segundos", font=("Segoe UI", 9), fg="#94a3b8", bg="#0b192c").pack(anchor="w")

        body = tk.Frame(dlg, bg="#ffffff", padx=16, pady=12)
        body.pack(fill=tk.BOTH, expand=True)

        tk.Label(body, text=f"Total de datos confidenciales anonimizados: {total_redactions}", font=("Segoe UI", 10, "bold"), fg="#0f172a", bg="#ffffff").pack(anchor="w", pady=(0, 6))

        box_frame = tk.Frame(body, bg="#f8fafc", bd=1, relief=tk.SOLID)
        box_frame.pack(fill=tk.BOTH, expand=True, pady=4)

        txt_rep = tk.Text(box_frame, wrap=tk.WORD, font=("Segoe UI", 9), bg="#f8fafc", bd=0, padx=8, pady=6)
        txt_rep.pack(fill=tk.BOTH, expand=True)

        if sin_texto:
            txt_rep.tag_configure("aviso", foreground="#b91c1c", font=("Segoe UI", 9, "bold"))
            txt_rep.insert(tk.END, f"⚠ NO ANONIMIZADOS ({len(sin_texto)}): {', '.join(sin_texto)}\n", "aviso")
            txt_rep.insert(tk.END, file_handlers.AVISO_SIN_TEXTO + "\n\n", "aviso")
        if summary_counts:
            for cat, count in sorted(summary_counts.items(), key=lambda x: x[1], reverse=True):
                txt_rep.insert(tk.END, f"• {cat}: {count} coincidencia(s)\n")
        else:
            txt_rep.insert(tk.END, "No se detectaron datos que coincidieran con las reglas activadas.\n")

        dest_text = f"Documentos guardados en:\n{out_dir}" if out_mode == "new_folder" else "Archivos guardados en su carpeta original."
        txt_rep.insert(tk.END, f"\nDestino:\n{dest_text}\n")
        if acta_report_paths:
            txt_rep.insert(tk.END, "\nInformes de actas y copias .anon.md\n" + "\n".join(acta_report_paths) + "\n")

        if report_path and os.path.exists(report_path):
            txt_rep.insert(tk.END, f"\n📜 Certificado de Auditoría SHA-256:\n{report_path}\n")

        txt_rep.config(state=tk.DISABLED)

        bot_bar = tk.Frame(dlg, bg="#f1f5f9", padx=12, pady=10)
        bot_bar.pack(fill=tk.X, side=tk.BOTTOM)

        if out_mode == "new_folder":
            ttk.Button(bot_bar, text="📂 Abrir Carpeta de Salida", style="Primary.TButton", command=self._open_output_dir).pack(side=tk.LEFT, padx=4)

        if report_path and os.path.exists(report_path):
            def _open_report():
                if os.name == "nt":
                    os.startfile(report_path)
                else:
                    subprocess.Popen(["xdg-open", report_path])
            ttk.Button(bot_bar, text="📜 Ver Certificado", command=_open_report).pack(side=tk.LEFT, padx=4)

        ttk.Button(bot_bar, text="Aceptar", command=dlg.destroy).pack(side=tk.RIGHT, padx=4)

    def _show_about_dialog(self):
        about_win = tk.Toplevel(self.root)
        about_win.title("Acerca de FOCA")
        about_win.geometry("540x480")
        about_win.resizable(False, False)
        self._center_window(about_win, 540, 480)

        if self.logo_icon_img:
            about_win.iconphoto(False, self.logo_icon_img)

        top_f = tk.Frame(about_win, bg="#0b192c", pady=16)
        top_f.pack(fill=tk.X)

        if self.logo_about_img:
            lbl_logo = tk.Label(top_f, image=self.logo_about_img, bg="#0b192c")
            lbl_logo.pack()

        tk.Label(top_f, text=f"FOCA v{APP_VERSION}", font=("Segoe UI", 16, "bold"), fg="#38bdf8", bg="#0b192c").pack(pady=(4, 0))
        tk.Label(top_f, text="Limpiador y Anonimizador Local de Documentos Multi-formato", font=("Segoe UI", 9), fg="#94a3b8", bg="#0b192c").pack()

        content_f = tk.Frame(about_win, bg="#ffffff", padx=20, pady=14)
        content_f.pack(fill=tk.BOTH, expand=True)

        desc = (
            "FOCA es una herramienta de privacidad y sanitización diseñada para ejecutarse "
            "100% en local y offline, sin realizar llamadas a APIs externas, sin telemetría "
            "y sin enviar información personal a la nube o a LLMs.\n\n"
            "✨ Novedades y Capacidades v2.0:\n"
            "• Soporte multi-formato: Markdown (.md), Word (.docx), PDF (.pdf) y texto (.txt).\n"
            "• Seudonimización consistente (PERSONA_1, PERSONA_2...) para preservar contexto.\n"
            "• Certificados de auditoría y trazabilidad con huellas SHA-256 (RGPD / LOPD).\n"
            "• Arrastrar y soltar nativo de Windows (Drag & Drop).\n"
            "• Modo Oscuro y Modo Claro adaptables con un solo clic.\n"
            "• Detección de DNI/NIE, IBAN, Seguridad Social, Matrículas, nombres, domicilios y teléfonos."
        )
        tk.Label(content_f, text=desc, font=("Segoe UI", 9), justify=tk.LEFT, wraplength=490, bg="#ffffff", fg="#334155").pack(anchor="w")

        btn_close = ttk.Button(about_win, text="Cerrar", command=about_win.destroy)
        btn_close.pack(pady=(0, 12))

    def _load_config(self):
        if not os.path.exists(CONFIG_FILE):
            return
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)

            if "dark_mode" in data:
                self.dark_mode = bool(data["dark_mode"])
                self._apply_theme()
            if "output_mode" in data and data["output_mode"] in ("new_folder", "overwrite"):
                self.output_mode_var.set(data["output_mode"])
            if "output_dir" in data and data["output_dir"]:
                self.output_dir_var.set(data["output_dir"])
            if "clean_mode" in data and data["clean_mode"] in ("replace", "pseudonym", "delete"):
                self.clean_mode_var.set(data["clean_mode"])
            if "custom_mask" in data:
                self.custom_mask_var.set(data["custom_mask"])
            if "make_backup" in data:
                self.make_backup_var.set(bool(data["make_backup"]))
            if "generate_audit" in data:
                self.generate_audit_var.set(bool(data["generate_audit"]))
            if "custom_words" in data:
                self.txt_custom_words.insert(0, data["custom_words"])
            if isinstance(data.get("geo_zones"), list):
                self.geo_zones = [str(z) for z in data["geo_zones"]]
                self._refresh_geo_button()
            self._on_dest_mode_change()
            self._update_status_stats()
        except Exception:
            pass

    def _save_config(self):
        try:
            data = {
                "dark_mode": self.dark_mode,
                "output_mode": self.output_mode_var.get(),
                "output_dir": self.output_dir_var.get(),
                "clean_mode": self.clean_mode_var.get(),
                "custom_mask": self.custom_mask_var.get(),
                "make_backup": self.make_backup_var.get(),
                "generate_audit": self.generate_audit_var.get(),
                "custom_words": self.txt_custom_words.get(),
                "geo_zones": self.geo_zones,
            }
            with open(CONFIG_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
        except Exception:
            pass

    def _on_close(self):
        self._save_config()
        self.root.destroy()


def launch_gui():
    root = tk.Tk()
    app = MarkdownSanitizerGUI(root)
    root.mainloop()


if __name__ == "__main__":
    launch_gui()
