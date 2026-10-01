"""
gui.py - Interfaz gráfica de usuario en Tkinter para anonimizar y limpiar archivos Markdown en local.
"""

import os
import shutil
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List, Set

from sanitizer import MarkdownSanitizer, SanitizeResult


class MarkdownSanitizerGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Limpiador y Anonimizador de Markdown (100% Local / Offline)")
        self.root.geometry("980x740")
        self.root.minsize(800, 600)

        # Configurar estilos visuales
        self.style = ttk.Style()
        self.style.theme_use("clam")
        
        # Paleta de colores sobria y moderna
        self.root.configure(bg="#f4f6f9")
        self.style.configure("TFrame", background="#f4f6f9")
        self.style.configure("TLabelframe", background="#f4f6f9", font=("Segoe UI", 10, "bold"))
        self.style.configure("TLabelframe.Label", background="#f4f6f9", foreground="#1e293b")
        self.style.configure("TLabel", background="#f4f6f9", font=("Segoe UI", 9), foreground="#334155")
        self.style.configure("TButton", font=("Segoe UI", 9, "bold"), padding=5)
        self.style.configure("Primary.TButton", font=("Segoe UI", 10, "bold"), background="#2563eb", foreground="#ffffff")
        self.style.map("Primary.TButton", background=[("active", "#1d4ed8")])
        self.style.configure("TCheckbutton", background="#f4f6f9", font=("Segoe UI", 9))
        self.style.configure("TRadiobutton", background="#f4f6f9", font=("Segoe UI", 9))

        # Estado interno
        self.file_paths: List[str] = []
        self.rule_vars: Dict[str, tk.BooleanVar] = {}
        self.clean_mode_var = tk.StringVar(value="replace")
        self.custom_mask_var = tk.StringVar(value="")
        self.output_mode_var = tk.StringVar(value="new_folder")
        self.output_dir_var = tk.StringVar(value=os.path.join(os.getcwd(), "md_limpios"))
        self.make_backup_var = tk.BooleanVar(value=True)

        self.sanitizer = MarkdownSanitizer()

        # Construir Interfaz
        self._build_ui()

    def _build_ui(self):
        # Header
        header_frame = tk.Frame(self.root, bg="#1e293b", padx=16, pady=12)
        header_frame.pack(fill=tk.X)

        title_lbl = tk.Label(
            header_frame,
            text="🛡️ Limpiador y Anonimizador de Archivos Markdown",
            font=("Segoe UI", 14, "bold"),
            fg="#ffffff",
            bg="#1e293b",
        )
        title_lbl.pack(anchor="w")

        sub_lbl = tk.Label(
            header_frame,
            text="Procesamiento 100% en local y offline sin envío de datos ni uso de LLMs externos.",
            font=("Segoe UI", 9),
            fg="#94a3b8",
            bg="#1e293b",
        )
        sub_lbl.pack(anchor="w")

        # Contenedor Principal (2 columnas: Izquierda=Archivos y Opciones, Derecha=Reglas y Previa)
        main_paned = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        main_paned.pack(fill=tk.BOTH, expand=True, padx=12, pady=10)

        left_frame = ttk.Frame(main_paned)
        right_frame = ttk.Frame(main_paned)
        main_paned.add(left_frame, weight=3)
        main_paned.add(right_frame, weight=2)

        # --- COLUMNA IZQUIERDA ---
        # 1. Selección de Archivos
        files_group = ttk.LabelFrame(left_frame, text=" 1. Archivos Markdown (.md) a Procesar ")
        files_group.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)

        btn_row = ttk.Frame(files_group)
        btn_row.pack(fill=tk.X, padx=8, pady=6)

        ttk.Button(btn_row, text="📄 Añadir Archivos", command=self._add_files).pack(side=tk.LEFT, padx=3)
        ttk.Button(btn_row, text="📁 Añadir Carpeta", command=self._add_folder).pack(side=tk.LEFT, padx=3)
        ttk.Button(btn_row, text="🗑️ Limpiar Lista", command=self._clear_files).pack(side=tk.LEFT, padx=3)

        # Treeview para listado de archivos
        columns = ("name", "changes", "status")
        self.file_tree = ttk.Treeview(files_group, columns=columns, show="headings", selectmode="browse", height=9)
        self.file_tree.heading("name", text="Archivo / Ruta", anchor="w")
        self.file_tree.heading("changes", text="Coincidencias", anchor="center")
        self.file_tree.heading("status", text="Estado", anchor="center")
        self.file_tree.column("name", width=300, anchor="w")
        self.file_tree.column("changes", width=90, anchor="center")
        self.file_tree.column("status", width=90, anchor="center")

        tree_scroll = ttk.Scrollbar(files_group, orient=tk.VERTICAL, command=self.file_tree.yview)
        self.file_tree.configure(yscrollcommand=tree_scroll.set)

        self.file_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(8, 0), pady=(0, 8))
        tree_scroll.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 8), pady=(0, 8))

        # 2. Destino de los Archivos
        dest_group = ttk.LabelFrame(left_frame, text=" 2. Destino de Guardado ")
        dest_group.pack(fill=tk.X, padx=4, pady=6)

        r1 = ttk.Radiobutton(
            dest_group,
            text="Guardar en nueva carpeta:",
            variable=self.output_mode_var,
            value="new_folder",
            command=self._on_dest_mode_change,
        )
        r1.pack(anchor="w", padx=8, pady=(4, 2))

        dir_sel_row = ttk.Frame(dest_group)
        dir_sel_row.pack(fill=tk.X, padx=24, pady=2)
        self.txt_out_dir = ttk.Entry(dir_sel_row, textvariable=self.output_dir_var)
        self.txt_out_dir.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.btn_browse_dir = ttk.Button(dir_sel_row, text="Explorar...", command=self._browse_output_dir)
        self.btn_browse_dir.pack(side=tk.LEFT, padx=(4, 2))
        self.btn_open_out_dir = ttk.Button(dir_sel_row, text="📂 Abrir", command=self._open_output_dir)
        self.btn_open_out_dir.pack(side=tk.LEFT, padx=(2, 0))

        r2 = ttk.Radiobutton(
            dest_group,
            text="Sobrescribir archivos originales",
            variable=self.output_mode_var,
            value="overwrite",
            command=self._on_dest_mode_change,
        )
        r2.pack(anchor="w", padx=8, pady=(4, 2))

        self.chk_backup = ttk.Checkbutton(
            dest_group,
            text="Crear copia de seguridad (.bak) antes de sobrescribir",
            variable=self.make_backup_var,
        )
        self.chk_backup.pack(anchor="w", padx=24, pady=(0, 6))

        # --- COLUMNA DERECHA ---
        # 3. Reglas de Detección
        rules_group = ttk.LabelFrame(right_frame, text=" 3. Reglas de Detección y Eliminación ")
        rules_group.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)

        canvas = tk.Canvas(rules_group, bg="#f4f6f9", highlightthickness=0)
        rules_scrollbar = ttk.Scrollbar(rules_group, orient="vertical", command=canvas.yview)
        rules_scroll_frame = ttk.Frame(canvas)

        rules_scroll_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )

        canvas.create_window((0, 0), window=rules_scroll_frame, anchor="nw")
        canvas.configure(yscrollcommand=rules_scrollbar.set)

        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 0), pady=4)
        rules_scrollbar.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 4), pady=4)

        for rule_id, rule in self.sanitizer.rules.items():
            var = tk.BooleanVar(value=rule.enabled)
            self.rule_vars[rule_id] = var
            chk = ttk.Checkbutton(
                rules_scroll_frame,
                text=f"{rule.name}",
                variable=var,
            )
            chk.pack(anchor="w", pady=(4, 0))
            desc_lbl = ttk.Label(rules_scroll_frame, text=f"   ℹ️ {rule.description}", font=("Segoe UI", 8), foreground="#64748b", wraplength=350)
            desc_lbl.pack(anchor="w", pady=(0, 2))

        # 4. Modo de Limpieza / Reemplazo
        mode_group = ttk.LabelFrame(right_frame, text=" 4. Acción de Limpieza ")
        mode_group.pack(fill=tk.X, padx=4, pady=4)

        ttk.Radiobutton(
            mode_group,
            text="Sustituir por etiquetas (ej. [EMAIL_ELIMINADO], [ID_ELIMINADO])",
            variable=self.clean_mode_var,
            value="replace",
        ).pack(anchor="w", padx=8, pady=2)

        ttk.Radiobutton(
            mode_group,
            text="Eliminar totalmente (dejar el espacio en blanco o borrar el dato)",
            variable=self.clean_mode_var,
            value="delete",
        ).pack(anchor="w", padx=8, pady=2)

        mask_row = ttk.Frame(mode_group)
        mask_row.pack(fill=tk.X, padx=8, pady=(4, 6))
        ttk.Label(mask_row, text="Máscara personalizada (opcional):").pack(side=tk.LEFT)
        ttk.Entry(mask_row, textvariable=self.custom_mask_var, width=18).pack(side=tk.LEFT, padx=4)

        # 5. Palabras / Términos personalizados
        custom_group = ttk.LabelFrame(right_frame, text=" 5. Términos o Nombres Específicos (Opcional) ")
        custom_group.pack(fill=tk.X, padx=4, pady=4)

        ttk.Label(custom_group, text="Escribe palabras/nombres a eliminar (separados por comas):", font=("Segoe UI", 8)).pack(anchor="w", padx=8, pady=2)
        self.txt_custom_words = ttk.Entry(custom_group)
        self.txt_custom_words.pack(fill=tk.X, padx=8, pady=(0, 6))

        # --- SECCIÓN INFERIOR: BOTONES Y PROGRESO ---
        bottom_frame = tk.Frame(self.root, bg="#e2e8f0", padx=12, pady=10)
        bottom_frame.pack(fill=tk.X, side=tk.BOTTOM)

        self.progress_bar = ttk.Progressbar(bottom_frame, mode="determinate")
        self.progress_bar.pack(fill=tk.X, pady=(0, 6))

        action_row = tk.Frame(bottom_frame, bg="#e2e8f0")
        action_row.pack(fill=tk.X)

        self.status_lbl = tk.Label(action_row, text="Listo para procesar.", font=("Segoe UI", 9), bg="#e2e8f0", fg="#334155")
        self.status_lbl.pack(side=tk.LEFT)

        self.btn_preview = ttk.Button(action_row, text="👁️ Vista Previa (Archivo Seleccionado)", command=self._show_preview)
        self.btn_preview.pack(side=tk.RIGHT, padx=4)

        self.btn_process = ttk.Button(
            action_row,
            text="🚀 PROCESAR ARCHIVOS",
            style="Primary.TButton",
            command=self._start_processing_thread,
        )
        self.btn_process.pack(side=tk.RIGHT, padx=4)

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
            out_dir = os.path.join(os.getcwd(), "md_limpios")
        try:
            os.makedirs(out_dir, exist_ok=True)
            if os.name == "nt":
                os.startfile(out_dir)
            else:
                import subprocess
                subprocess.Popen(["xdg-open", out_dir])
        except Exception as e:
            messagebox.showerror("Error al abrir carpeta", str(e))

    def _add_files(self):
        files = filedialog.askopenfilenames(
            title="Seleccionar Archivos Markdown",
            filetypes=[("Archivos Markdown", "*.md"), ("Todos los archivos", "*.*")],
        )
        if files:
            for f in files:
                norm_f = os.path.normpath(f)
                if norm_f not in self.file_paths:
                    self.file_paths.append(norm_f)
                    self.file_tree.insert("", tk.END, iid=norm_f, values=(norm_f, "-", "Pendiente"))
            self.status_lbl.config(text=f"{len(self.file_paths)} archivo(s) cargado(s).")

    def _add_folder(self):
        folder = filedialog.askdirectory(title="Seleccionar Carpeta con Archivos Markdown")
        if folder:
            added = 0
            for root_dir, _, files in os.walk(folder):
                for f in files:
                    if f.lower().endswith(".md"):
                        full_path = os.path.normpath(os.path.join(root_dir, f))
                        if full_path not in self.file_paths:
                            self.file_paths.append(full_path)
                            self.file_tree.insert("", tk.END, iid=full_path, values=(full_path, "-", "Pendiente"))
                            added += 1
            self.status_lbl.config(text=f"Se añadieron {added} archivo(s) .md. Total: {len(self.file_paths)}")

    def _clear_files(self):
        self.file_paths.clear()
        for item in self.file_tree.get_children():
            self.file_tree.delete(item)
        self.status_lbl.config(text="Lista vaciada.")
        self.progress_bar["value"] = 0

    def _configure_sanitizer_from_ui(self) -> MarkdownSanitizer:
        mode = self.clean_mode_var.get()
        mask = self.custom_mask_var.get().strip() or None
        san = MarkdownSanitizer(mode=mode, mask_tag=mask)

        for rule_id, var in self.rule_vars.items():
            san.set_rule_enabled(rule_id, var.get())

        custom_text = self.txt_custom_words.get().strip()
        if custom_text:
            words = [w.strip() for w in custom_text.split(",") if w.strip()]
            san.set_custom_words(words)

        return san

    def _show_preview(self):
        selected_item = self.file_tree.selection()
        if not selected_item:
            if self.file_paths:
                selected_item = [self.file_paths[0]]
            else:
                messagebox.showwarning("Atención", "Por favor, selecciona un archivo de la lista para previsualizar.")
                return

        file_path = selected_item[0]
        if not os.path.isfile(file_path):
            messagebox.showerror("Error", f"No se pudo encontrar el archivo: {file_path}")
            return

        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except Exception as e:
            messagebox.showerror("Error al leer archivo", str(e))
            return

        san = self._configure_sanitizer_from_ui()
        res = san.sanitize(content)

        # Ventana de diálogo de vista previa
        preview_win = tk.Toplevel(self.root)
        preview_win.title(f"Vista Previa: {os.path.basename(file_path)}")
        preview_win.geometry("900x560")

        header_lbl = tk.Label(
            preview_win,
            text=f"Archivo: {file_path}\nCoincidencias encontradas: {res.total_changes}",
            font=("Segoe UI", 10, "bold"),
            pady=8,
        )
        header_lbl.pack(fill=tk.X)

        if res.matches_count:
            details = " | ".join([f"{k}: {v}" for k, v in res.matches_count.items()])
            tk.Label(preview_win, text=f"Detalles: {details}", fg="#2563eb", font=("Segoe UI", 9)).pack()

        diff_paned = ttk.PanedWindow(preview_win, orient=tk.HORIZONTAL)
        diff_paned.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        # Original
        orig_frame = ttk.LabelFrame(diff_paned, text=" Original ")
        txt_orig = tk.Text(orig_frame, wrap=tk.NONE, font=("Consolas", 10))
        txt_orig.insert("1.0", content)
        txt_orig.config(state=tk.DISABLED)
        txt_orig.pack(fill=tk.BOTH, expand=True)
        diff_paned.add(orig_frame, weight=1)

        # Limpio
        clean_frame = ttk.LabelFrame(diff_paned, text=" Resultado Limpio ")
        txt_clean = tk.Text(clean_frame, wrap=tk.NONE, font=("Consolas", 10), bg="#f8fafc")
        txt_clean.insert("1.0", res.cleaned_text)
        txt_clean.config(state=tk.DISABLED)
        txt_clean.pack(fill=tk.BOTH, expand=True)
        diff_paned.add(clean_frame, weight=1)

    def _start_processing_thread(self):
        if not self.file_paths:
            messagebox.showwarning("Atención", "No hay archivos en la lista para procesar.")
            return

        # Desactivar botón mientras corre
        self.btn_process.config(state=tk.DISABLED)
        self.btn_preview.config(state=tk.DISABLED)
        threading.Thread(target=self._process_files, daemon=True).start()

    def _process_files(self):
        san = self._configure_sanitizer_from_ui()
        out_mode = self.output_mode_var.get()
        out_dir = self.output_dir_var.get().strip()
        make_backup = self.make_backup_var.get()

        if out_mode == "new_folder" and not os.path.exists(out_dir):
            try:
                os.makedirs(out_dir, exist_ok=True)
            except Exception as e:
                self.root.after(0, lambda: messagebox.showerror("Error al crear carpeta", str(e)))
                self.root.after(0, self._enable_buttons)
                return

        total_files = len(self.file_paths)
        total_redactions = 0
        summary_counts: Dict[str, int] = {}

        for idx, file_path in enumerate(self.file_paths):
            try:
                with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read()

                res: SanitizeResult = san.sanitize(content)
                total_redactions += res.total_changes

                for k, v in res.matches_count.items():
                    summary_counts[k] = summary_counts.get(k, 0) + v

                # Determinar ruta de guardado
                if out_mode == "new_folder":
                    # Conservar nombre del archivo
                    filename = os.path.basename(file_path)
                    dest_file = os.path.join(out_dir, filename)
                    with open(dest_file, "w", encoding="utf-8") as f:
                        f.write(res.cleaned_text)
                else:
                    if make_backup:
                        shutil.copy2(file_path, file_path + ".bak")
                    with open(file_path, "w", encoding="utf-8") as f:
                        f.write(res.cleaned_text)

                status_text = "Completado"
                changes_text = f"{res.total_changes} cambios"

                self.root.after(0, self._update_tree_item, file_path, changes_text, status_text)

            except Exception as e:
                self.root.after(0, self._update_tree_item, file_path, "Error", str(e)[:15])

            progress = int(((idx + 1) / total_files) * 100)
            self.root.after(0, self._update_progress, progress, f"Procesando {idx+1}/{total_files}...")

        # Finalizado
        self.root.after(0, self._finish_processing, total_files, total_redactions, summary_counts, out_mode, out_dir)

    def _update_tree_item(self, iid, changes, status):
        if self.file_tree.exists(iid):
            self.file_tree.item(iid, values=(iid, changes, status))

    def _update_progress(self, val, text):
        self.progress_bar["value"] = val
        self.status_lbl.config(text=text)

    def _enable_buttons(self):
        self.btn_process.config(state=tk.NORMAL)
        self.btn_preview.config(state=tk.NORMAL)

    def _finish_processing(self, total_files, total_redactions, summary_counts, out_mode, out_dir):
        self._enable_buttons()
        self.status_lbl.config(text=f"Proceso finalizado. Total: {total_redactions} datos eliminados/redactados.")

        detail_lines = [f"• {k}: {v}" for k, v in summary_counts.items()]
        detail_msg = "\n".join(detail_lines) if detail_lines else "No se detectaron datos que coincidieran con las reglas."

        dest_msg = f"Archivos guardados en: {out_dir}" if out_mode == "new_folder" else "Archivos sobrescritos in situ (con copias .bak)."

        full_msg = (
            f"Se han procesado {total_files} archivo(s) Markdown con éxito.\n\n"
            f"Total de modificaciones: {total_redactions}\n\n"
            f"Desglose:\n{detail_msg}\n\n{dest_msg}"
        )

        if out_mode == "new_folder":
            open_folder = messagebox.askyesno(
                "¡Proceso Completado!",
                f"{full_msg}\n\n¿Deseas abrir la carpeta de salida en el Explorador de Windows ahora?",
            )
            if open_folder:
                self._open_output_dir()
        else:
            messagebox.showinfo("¡Proceso Completado!", full_msg)


def launch_gui():
    root = tk.Tk()
    app = MarkdownSanitizerGUI(root)
    root.mainloop()


if __name__ == "__main__":
    launch_gui()
