import tkinter as tk
from tkinter import scrolledtext, filedialog, messagebox
from tkinter import ttk
import threading
import os
import time
import json
from datetime import datetime
from watchdog.observers import Observer

# Importation des modules de détection depuis le dossier detectors
from detectors.network_monitor import NetworkHeuristicDetector
from detectors.file_monitor import FileEventHandler
from detectors.upload_monitor import FileUploadDetector, SCAPY_AVAILABLE

class BlueDetectionApp(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title("Blue Detection - Détecteur d'Exfiltration Avancé")
        self.geometry("1000x750")
        self.configure(bg="#0a0e27") 

        # Variables
        self.monitoring = False
        self.folder_path = tk.StringVar(value=os.path.expanduser("~/Documents"))
        self.observer = None
        self.heuristic_engine = NetworkHeuristicDetector()
        self.upload_detector = None
        self.alert_count = {"FILE": 0, "NET": 0, "UPLOAD": 0}
        self.uploaded_files = [] 

        self.protocol("WM_DELETE_WINDOW", self.on_closing)
        self._setup_ui()

    def _setup_ui(self):
        # --- HEADER ---
        header_frame = tk.Frame(self, bg="#1a1f3a", pady=15)
        header_frame.pack(fill="x")
        
        lbl_title = tk.Label(header_frame, text="🔵 BLUE DETECTION", 
                            font=("Segoe UI", 20, "bold"), bg="#1a1f3a", fg="#00d4ff")
        lbl_title.pack()
        
        lbl_subtitle = tk.Label(header_frame, text="Advanced Data Exfiltration Detection System", 
                               font=("Segoe UI", 9), bg="#1a1f3a", fg="#7a8fb8")
        lbl_subtitle.pack()

        self.status_label = tk.Label(header_frame, text="● INACTIF", 
                                     font=("Segoe UI", 11, "bold"), 
                                     bg="#1a1f3a", fg="#ff4757")
        self.status_label.pack(pady=5)

        # --- STATISTICS PANEL ---
        stats_frame = tk.Frame(self, bg="#1a1f3a", pady=8)
        stats_frame.pack(fill="x", padx=10)

        self.stats_file = tk.Label(stats_frame, text="📁 Fichiers: 0", 
                                   bg="#1a1f3a", fg="#feca57", font=("Segoe UI", 10))
        self.stats_file.pack(side="left", padx=25)

        self.stats_net = tk.Label(stats_frame, text="🌐 Réseau: 0", 
                                  bg="#1a1f3a", fg="#ff6b6b", font=("Segoe UI", 10))
        self.stats_net.pack(side="left", padx=25)
        
        self.stats_upload = tk.Label(stats_frame, text="📤 Uploads: 0", 
                                     bg="#1a1f3a", fg="#00d4ff", font=("Segoe UI", 10, "bold"))
        self.stats_upload.pack(side="left", padx=25)

        # --- CONFIGURATION ZONE ---
        config_frame = tk.Frame(self, bg="#0a0e27", pady=10, padx=15)
        config_frame.pack(fill="x")

        tk.Label(config_frame, text="📂 Dossier à surveiller :", 
                bg="#0a0e27", fg="#7a8fb8", font=("Segoe UI", 10)).pack(anchor="w", pady=3)
        
        path_frame = tk.Frame(config_frame, bg="#0a0e27")
        path_frame.pack(fill="x", pady=5)
        
        path_box = tk.Entry(path_frame, textvariable=self.folder_path, 
                           width=70, bg="#1a1f3a", fg="white", insertbackground="#00d4ff",
                           font=("Consolas", 10), relief="flat", bd=2)
        path_box.pack(side="left", padx=5, ipady=5)
        
        btn_browse = tk.Button(path_frame, text="📁 Parcourir", 
                              command=self.browse_folder, 
                              bg="#2c3e50", fg="white", font=("Segoe UI", 9),
                              relief="flat", cursor="hand2")
        btn_browse.pack(side="left", padx=5)

        # --- BUTTONS ---
        btn_frame = tk.Frame(self, bg="#0a0e27", pady=15)
        btn_frame.pack()

        self.btn_start = tk.Button(btn_frame, text="▶ DÉMARRER", 
                                   command=self.start_monitoring, 
                                   bg="#5f27cd", fg="white", 
                                   font=("Segoe UI", 12, "bold"), 
                                   width=20, height=2, relief="flat", cursor="hand2")
        self.btn_start.pack(side="left", padx=10)

        self.btn_stop = tk.Button(btn_frame, text="⏹ ARRÊTER", 
                                  command=self.stop_monitoring, 
                                  bg="#ff4757", fg="white", 
                                  font=("Segoe UI", 12, "bold"), 
                                  width=15, height=2, state="disabled", relief="flat")
        self.btn_stop.pack(side="left", padx=10)

        btn_save = tk.Button(btn_frame, text="💾 Sauvegarder", 
                            command=self.save_logs,
                            bg="#00d4ff", fg="#0a0e27", 
                            font=("Segoe UI", 10, "bold"), width=15, relief="flat", cursor="hand2")
        btn_save.pack(side="left", padx=10)

        # --- TABS ---
        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=10, pady=5)

        style = ttk.Style()
        style.theme_use('default')
        style.configure('TNotebook', background="#0a0e27", borderwidth=0)
        style.configure('TNotebook.Tab', background="#1a1f3a", foreground="white", 
                        padding=[20, 10], font=("Segoe UI", 10))
        style.map('TNotebook.Tab', background=[('selected', '#5f27cd')])

        # TAB 1: Logs
        log_frame = tk.Frame(notebook, bg="#0a0e27")
        notebook.add(log_frame, text="📋 Journal des Alertes")

        self.log_area = scrolledtext.ScrolledText(log_frame, bg="#1a1f3a", 
                                                  fg="#abb2bf", 
                                                  font=("Consolas", 10),
                                                  wrap=tk.WORD, relief="flat", bd=0)
        self.log_area.pack(fill="both", expand=True, padx=5, pady=5)
        
        self.log_area.tag_config("FILE", foreground="#feca57")   
        self.log_area.tag_config("NET", foreground="#ff6b6b")    
        self.log_area.tag_config("UPLOAD", foreground="#00d4ff", font=("Consolas", 10, "bold"))
        self.log_area.tag_config("INFO", foreground="#7a8fb8")   
        self.log_area.tag_config("CRITICAL", foreground="#ff0000", font=("Consolas", 11, "bold"))

        # TAB 2: Uploads
        upload_frame = tk.Frame(notebook, bg="#0a0e27")
        notebook.add(upload_frame, text="📤 Fichiers Uploadés")

        self.upload_tree = ttk.Treeview(upload_frame, columns=("time", "file", "dest", "size"), 
                                        show="headings", height=20)
        self.upload_tree.heading("time", text="Heure")
        self.upload_tree.heading("file", text="Fichier")
        self.upload_tree.heading("dest", text="Destination")
        self.upload_tree.heading("size", text="Taille")
        self.upload_tree.pack(fill="both", expand=True, padx=5, pady=5)
        
        self.log_message("INFO", "🔵 BLUE DETECTION - Prêt à démarrer.")

    # --- LOGIC ---
    def browse_folder(self):
        path = filedialog.askdirectory()
        if path:
            self.folder_path.set(path)

    def log_message(self, tag, message):
        self.after(0, self._safe_log_insert, tag, message)

    def _safe_log_insert(self, tag, message):
        timestamp = datetime.now().strftime("%H:%M:%S")
        full_msg = f"[{timestamp}] {message}\n"
        self.log_area.insert(tk.END, full_msg, tag)
        self.log_area.see(tk.END)

    def update_stats(self, alert_type):
        self.alert_count[alert_type] += 1
        self.stats_file.config(text=f"📁 Fichiers: {self.alert_count['FILE']}")
        self.stats_net.config(text=f"🌐 Réseau: {self.alert_count['NET']}")
        self.stats_upload.config(text=f"📤 Uploads: {self.alert_count['UPLOAD']}")

    def handle_upload_detection(self, message, data=None):
        if isinstance(message, str):
            if message.startswith("[UPLOAD]"):
                self.log_message("UPLOAD", message)
                if data:
                    self.uploaded_files.append(data)
                    self.upload_tree.insert("", 0, values=(
                        data.get("timestamp", ""),
                        data.get("filename", ""),
                        data.get("destination", ""),
                        f"{data.get('size', 0) / 1024:.1f} KB"
                    ))
                    self.update_stats("UPLOAD")
            else:
                self.log_message("INFO", message)

    def file_alert_callback(self, action, filepath):
        filename = os.path.basename(filepath)
        SENSITIVE = ["pass", "secret", "confid", "key", "private"]
        is_sensitive = any(kw in filename.lower() for kw in SENSITIVE)
        
        msg = f"FICHIER {action} : {filename}"
        if is_sensitive:
            self.log_message("CRITICAL", msg + " [🔴 SENSIBLE]")
        else:
            self.log_message("FILE", msg)
        self.update_stats("FILE")

    def network_loop(self):
        self.log_message("INFO", "🌐 Monitoring réseau démarré...")
        while self.monitoring:
            try:
                alert = self.heuristic_engine.update()
                if alert:
                    msg = alert.get("message", "")
                    tag = "CRITICAL" if alert.get("severity") == "CRITICAL" else "NET"
                    self.log_message(tag, msg)
                    self.update_stats("NET")
                time.sleep(1)
            except Exception:
                pass

    def start_monitoring(self):
        path = self.folder_path.get()
        if not os.path.exists(path):
            return

        self.monitoring = True
        self.btn_start.config(state="disabled")
        self.btn_stop.config(state="normal")
        self.status_label.config(text="● EN SURVEILLANCE", fg="#5fbf00")
        
        try:
            event_handler = FileEventHandler(self.file_alert_callback)
            self.observer = Observer()
            self.observer.schedule(event_handler, path, recursive=True)
            self.observer.start()

            self.net_thread = threading.Thread(target=self.network_loop, daemon=True)
            self.net_thread.start()
            
            if SCAPY_AVAILABLE:
                self.upload_detector = FileUploadDetector(self.handle_upload_detection)
                self.upload_detector.start()
            
        except Exception as e:
            self.log_message("CRITICAL", f"❌ ERREUR: {e}")
            self.stop_monitoring()

    def stop_monitoring(self):
        self.monitoring = False
        if self.upload_detector: self.upload_detector.stop()
        if self.observer: self.observer.stop()
        
        self.btn_start.config(state="normal")
        self.btn_stop.config(state="disabled")
        self.status_label.config(text="● INACTIF", fg="#ff4757")
        self.log_message("INFO", "⏹ SURVEILLANCE ARRÊTÉE")

    def save_logs(self):
        try:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"blue_log_{ts}.txt"
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(self.log_area.get("1.0", tk.END))
            messagebox.showinfo("Sauvegarde", f"✅ Logs sauvegardés: {filename}")
        except Exception:
            pass

    def on_closing(self):
        if self.monitoring:
            self.stop_monitoring()
        self.destroy()