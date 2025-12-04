import tkinter as tk
from tkinter import scrolledtext, filedialog, messagebox
from tkinter import ttk
import psutil
import time
import threading
import os
from collections import deque
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from datetime import datetime
import json

# Pour capturer les paquets réseau
try:
    from scapy.all import sniff, IP, TCP, Raw, conf
    SCAPY_AVAILABLE = True
    # Désactiver les warnings Scapy
    conf.verb = 0
except ImportError:
    SCAPY_AVAILABLE = False

# ==============================================================================
# 1. DÉTECTEUR DE NOMS DE FICHIERS UPLOADÉS
# ==============================================================================
class FileUploadDetector:
    """
    Analyse les paquets HTTP pour extraire les noms de fichiers uploadés.
    Fonctionne sur POST/PUT avec multipart/form-data.
    """
    def __init__(self, callback):
        self.callback = callback
        self.active = False
        self.captured_files = set()  # Pour éviter les doublons
        
    def start(self):
        """Démarre la capture de paquets"""
        if not SCAPY_AVAILABLE:
            self.callback("[WARN] Scapy non installé - Détection de noms de fichiers désactivée")
            self.callback("[INFO] Pour l'activer: pip install scapy")
            if os.name == 'nt':
                self.callback("[INFO] Windows: Installer Npcap depuis https://npcap.com/")
            return
            
        self.active = True
        thread = threading.Thread(target=self._capture_loop, daemon=True)
        thread.start()
        self.callback("[INFO] ✅ Détection de noms de fichiers activée (Deep Packet Inspection)")
    
    def stop(self):
        self.active = False
    
    def _capture_loop(self):
        """Boucle principale de capture"""
        try:
            sniff(
                filter="tcp and (port 80 or port 8080)",  # HTTP non-chiffré
                prn=self._analyze_packet,
                store=False,
                stop_filter=lambda x: not self.active
            )
        except PermissionError:
            self.callback("[ERROR] ❌ Privilèges administrateur requis pour la capture réseau")
            self.callback("[INFO] Sur Windows: Exécuter en tant qu'administrateur")
        except Exception as e:
            self.callback(f"[ERROR] Erreur capture réseau: {e}")
    
    def _analyze_packet(self, packet):
        """Analyse un paquet pour extraire les noms de fichiers"""
        try:
            if packet.haslayer(TCP) and packet.haslayer(Raw):
                payload = bytes(packet[Raw].load)
                
                # Détecter les requêtes POST/PUT
                if b"POST " in payload or b"PUT " in payload:
                    # Extraire le host
                    host = "unknown"
                    if b"Host: " in payload:
                        host_start = payload.find(b"Host: ") + 6
                        host_end = payload.find(b"\r\n", host_start)
                        if host_end != -1:
                            host = payload[host_start:host_end].decode('utf-8', errors='ignore')
                    
                    # Détecter multipart/form-data (upload de fichiers)
                    if b"Content-Type: multipart/form-data" in payload or b"filename=" in payload:
                        filenames = self._extract_filenames(payload)
                        
                        for filename in filenames:
                            file_key = f"{host}:{filename}"
                            if file_key not in self.captured_files:
                                self.captured_files.add(file_key)
                                
                                # Alerte avec détails
                                alert_data = {
                                    "filename": filename,
                                    "destination": host,
                                    "timestamp": datetime.now().strftime("%H:%M:%S"),
                                    "size": len(payload)
                                }
                                self.callback(f"[UPLOAD] 📤 Fichier détecté: {filename} → {host}", alert_data)
        
        except Exception as e:
            pass  # Ignorer les erreurs de parsing
    
    def _extract_filenames(self, payload):
        """Extrait les noms de fichiers depuis le payload HTTP"""
        filenames = []
        payload_str = payload.decode('utf-8', errors='ignore')
        
        # Pattern 1: filename="example.pdf"
        import re
        pattern1 = r'filename="([^"]+)"'
        matches1 = re.findall(pattern1, payload_str)
        filenames.extend(matches1)
        
        # Pattern 2: filename=example.pdf (sans guillemets)
        pattern2 = r'filename=([^\r\n;]+)'
        matches2 = re.findall(pattern2, payload_str)
        filenames.extend([m.strip().strip('"') for m in matches2 if m.strip() not in matches1])
        
        # Nettoyer les doublons
        return list(set([f for f in filenames if f and len(f) > 0]))

# ==============================================================================
# 2. MOTEUR HEURISTIQUE RÉSEAU (Amélioré)
# ==============================================================================
class NetworkHeuristicDetector:
    """
    Analyse le trafic sortant (Upload) selon deux fenêtres de temps :
    - Short Window : Détecte les pics violents (ex: envoi d'un fichier zip)
    - Long Window : Détecte l'exfiltration lente et constante
    """
    def __init__(self):
        # Configuration des seuils
        self.SHORT_WINDOW_SEC = 5
        self.SHORT_THRESHOLD_MB = 10.0  # 10 Mo en 5 sec = Alerte Pic
        
        self.LONG_WINDOW_SEC = 60
        self.LONG_THRESHOLD_MB = 50.0   # 50 Mo en 1 min = Alerte Lourde

        # Stockage des données (Historique glissant)
        self.history = deque(maxlen=120) 
        self.last_alert_time = 0
        self.last_bytes_sent = 0

    def update(self):
        """Appelé chaque seconde pour analyser le trafic."""
        try:
            now = time.time()
            net = psutil.net_io_counters()
            current_bytes_sent = net.bytes_sent
            
            # Initialisation au premier appel
            if self.last_bytes_sent == 0:
                self.last_bytes_sent = current_bytes_sent
                self.history.append((now, current_bytes_sent))
                return None
            
            self.history.append((now, current_bytes_sent))

            # Analyse Court Terme
            short_upload = self._get_bytes_in_window(now, self.SHORT_WINDOW_SEC)
            if short_upload > (self.SHORT_THRESHOLD_MB * 1024 * 1024):
                return self._trigger_alert("SHORT", short_upload)

            # Analyse Long Terme
            long_upload = self._get_bytes_in_window(now, self.LONG_WINDOW_SEC)
            if long_upload > (self.LONG_THRESHOLD_MB * 1024 * 1024):
                return self._trigger_alert("LONG", long_upload)

            self.last_bytes_sent = current_bytes_sent
            return None
            
        except Exception as e:
            return f"⚠️ Erreur monitoring réseau: {e}"

    def _get_bytes_in_window(self, now, window_seconds):
        """Calcule combien d'octets ont été envoyés durant les X dernières secondes."""
        if len(self.history) < 2:
            return 0
        
        # Chercher le premier élément DANS la fenêtre temporelle
        start_bytes = None
        for ts, bytes_val in self.history:
            if now - ts <= window_seconds:
                if start_bytes is None:
                    start_bytes = bytes_val
        
        # Si aucun point trouvé dans la fenêtre, utiliser le plus ancien
        if start_bytes is None:
            start_bytes = self.history[0][1]
        
        # Calculer la différence (protection contre valeurs négatives)
        current_bytes = self.history[-1][1]
        return max(0, current_bytes - start_bytes)

    def _trigger_alert(self, kind, bytes_val):
        now = time.time()
        # Cooldown de 10 secondes pour éviter le spam
        if now - self.last_alert_time < 10:
            return None
            
        self.last_alert_time = now
        mb_val = bytes_val / (1024 * 1024)
        
        if kind == "SHORT":
            return {
                "type": "SHORT",
                "message": f"🚨 PIC D'UPLOAD DÉTECTÉ (Short Window)\n   Volume: {mb_val:.2f} MB en {self.SHORT_WINDOW_SEC}s",
                "severity": "CRITICAL",
                "volume_mb": mb_val
            }
        else:
            return {
                "type": "LONG",
                "message": f"⚠️ EXFILTRATION SOUTENUE (Long Window)\n   Volume: {mb_val:.2f} MB en {self.LONG_WINDOW_SEC}s",
                "severity": "HIGH",
                "volume_mb": mb_val
            }

# ==============================================================================
# 3. MONITEUR DE FICHIERS (Watchdog)
# ==============================================================================
class FileEventHandler(FileSystemEventHandler):
    def __init__(self, callback_func):
        self.callback = callback_func
        self.last_events = {}  # Pour dédupliquer les événements

    def _should_process(self, path):
        """Évite les doublons d'événements"""
        now = time.time()
        if path in self.last_events:
            if now - self.last_events[path] < 1:  # Ignorer si < 1 seconde
                return False
        self.last_events[path] = now
        return True

    def on_modified(self, event):
        if not event.is_directory and self._should_process(event.src_path):
            self.callback("MODIFIÉ", event.src_path)

    def on_created(self, event):
        if not event.is_directory and self._should_process(event.src_path):
            self.callback("CRÉÉ", event.src_path)
            
    def on_deleted(self, event):
        if not event.is_directory and self._should_process(event.src_path):
            self.callback("SUPPRIMÉ", event.src_path)

# ==============================================================================
# 4. INTERFACE GRAPHIQUE (Tkinter)
# ==============================================================================
class BlueDetectionApp(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title("Blue Detection - Détecteur d'Exfiltration Avancé")
        self.geometry("1000x750")
        self.configure(bg="#0a0e27") # Dark blue theme

        # Variables
        self.monitoring = False
        self.folder_path = tk.StringVar(value=os.path.expanduser("~/Documents"))
        self.observer = None
        self.heuristic_engine = NetworkHeuristicDetector()
        self.upload_detector = None
        self.alert_count = {"FILE": 0, "NET": 0, "UPLOAD": 0}
        self.uploaded_files = []  # Liste des fichiers uploadés

        # Configuration de la fermeture propre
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

        # Status indicator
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

        # --- TABS (Logs et Uploads) ---
        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=10, pady=5)

        # Style pour les tabs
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
        
        # Configuration des tags de couleur
        self.log_area.tag_config("FILE", foreground="#feca57")   
        self.log_area.tag_config("NET", foreground="#ff6b6b")    
        self.log_area.tag_config("UPLOAD", foreground="#00d4ff", font=("Consolas", 10, "bold"))
        self.log_area.tag_config("INFO", foreground="#7a8fb8")   
        self.log_area.tag_config("CRITICAL", foreground="#ff0000", font=("Consolas", 11, "bold"))

        # TAB 2: Fichiers Uploadés
        upload_frame = tk.Frame(notebook, bg="#0a0e27")
        notebook.add(upload_frame, text="📤 Fichiers Uploadés")

        tk.Label(upload_frame, text="Liste des fichiers détectés en cours d'upload", 
                bg="#0a0e27", fg="#7a8fb8", font=("Segoe UI", 10)).pack(pady=10)

        self.upload_tree = ttk.Treeview(upload_frame, columns=("time", "file", "dest", "size"), 
                                       show="headings", height=20)
        self.upload_tree.heading("time", text="Heure")
        self.upload_tree.heading("file", text="Fichier")
        self.upload_tree.heading("dest", text="Destination")
        self.upload_tree.heading("size", text="Taille")
        
        self.upload_tree.column("time", width=100)
        self.upload_tree.column("file", width=300)
        self.upload_tree.column("dest", width=200)
        self.upload_tree.column("size", width=100)
        
        self.upload_tree.pack(fill="both", expand=True, padx=5, pady=5)
        
        # Message de bienvenue
        self.log_message("INFO", "="*80)
        self.log_message("INFO", "🔵 BLUE DETECTION - System Initialized")
        self.log_message("INFO", "="*80)
        self.log_message("INFO", "Configuration : Dossier surveillé par défaut : ~/Documents")
        self.log_message("INFO", "Fonctionnalités : Deep Packet Inspection activée")
        if SCAPY_AVAILABLE:
            self.log_message("INFO", "✅ Scapy détecté - Capture de noms de fichiers disponible")
        else:
            self.log_message("INFO", "⚠️ Scapy non installé - Installer pour activer DPI")
        self.log_message("INFO", "Prêt à démarrer la surveillance...")

    # --- LOGIC ---
    def browse_folder(self):
        path = filedialog.askdirectory()
        if path:
            self.folder_path.set(path)

    def log_message(self, tag, message):
        """Ajoute un message dans la console GUI (Thread-Safe)"""
        self.after(0, self._safe_log_insert, tag, message)

    def _safe_log_insert(self, tag, message):
        timestamp = datetime.now().strftime("%H:%M:%S")
        full_msg = f"[{timestamp}] {message}\n"
        self.log_area.insert(tk.END, full_msg, tag)
        self.log_area.see(tk.END)

    def update_stats(self, alert_type):
        """Met à jour les compteurs d'alertes"""
        self.alert_count[alert_type] += 1
        self.stats_file.config(text=f"📁 Fichiers: {self.alert_count['FILE']}")
        self.stats_net.config(text=f"🌐 Réseau: {self.alert_count['NET']}")
        self.stats_upload.config(text=f"📤 Uploads: {self.alert_count['UPLOAD']}")

    def handle_upload_detection(self, message, data=None):
        """Callback pour les uploads détectés"""
        if isinstance(message, str):
            if message.startswith("[UPLOAD]"):
                self.log_message("UPLOAD", message)
                
                if data:
                    # Ajouter à la liste des uploads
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
        """Appelé par Watchdog quand un fichier bouge."""
        filename = os.path.basename(filepath)
        
        # Liste étendue de mots-clés sensibles
        SENSITIVE_KEYWORDS = ["pass", "secret", "confid", "credential", 
                             "token", "api_key", "private", "backup", "fidelite", "admin"]
        SENSITIVE_EXTENSIONS = [".key", ".pem", ".p12", ".pfx", ".cer", 
                               ".kdb", ".kdbx", ".ppk", ".ssh"]
        
        # Détection Honeytoken ou Sensible
        is_sensitive = (
            any(kw in filename.lower() for kw in SENSITIVE_KEYWORDS) or
            any(filename.lower().endswith(ext) for ext in SENSITIVE_EXTENSIONS)
        )
        
        msg = f"FICHIER {action} : {filename}"
        if is_sensitive:
            msg += " [🔴 CONTENU SENSIBLE]"
            self.log_message("CRITICAL", msg)
        else:
            msg += f"\n   └─ Chemin: {filepath}"
            self.log_message("FILE", msg)
        
        self.update_stats("FILE")

    def network_loop(self):
        """Thread séparé pour surveiller le réseau."""
        self.log_message("INFO", "🌐 Monitoring réseau heuristique démarré...")
        
        while self.monitoring:
            try:
                alert = self.heuristic_engine.update()
                if alert:
                    if isinstance(alert, dict):
                        msg = alert.get("message", "")
                        if alert.get("severity") == "CRITICAL":
                            self.log_message("CRITICAL", msg)
                        else:
                            self.log_message("NET", msg)
                        self.update_stats("NET")
                    else:
                        self.log_message("NET", str(alert))
                        self.update_stats("NET")
                time.sleep(1)
            except Exception as e:
                self.log_message("INFO", f"⚠️ Erreur network_loop: {e}")
                time.sleep(5)

    def start_monitoring(self):
        path = self.folder_path.get()
        if not os.path.exists(path):
            messagebox.showerror("Erreur", f"Le dossier n'existe pas:\n{path}")
            return

        self.monitoring = True
        self.btn_start.config(state="disabled")
        self.btn_stop.config(state="normal")
        self.status_label.config(text="● EN SURVEILLANCE", fg="#5fbf00")
        
        self.log_message("INFO", "\n" + "="*80)
        self.log_message("CRITICAL", "🚀 DÉMARRAGE DE LA SURVEILLANCE")
        self.log_message("INFO", "="*80)
        self.log_message("INFO", f"📂 Dossier : {path}")
        self.log_message("INFO", f"⏰ Timestamp : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

        try:
            # 1. Watchdog (Fichiers)
            event_handler = FileEventHandler(self.file_alert_callback)
            self.observer = Observer()
            self.observer.schedule(event_handler, path, recursive=True)
            self.observer.start()
            self.log_message("INFO", "✅ Surveillance fichiers activée (Watchdog)")

            # 2. Network Thread (Heuristique)
            self.net_thread = threading.Thread(target=self.network_loop, daemon=True)
            self.net_thread.start()
            self.log_message("INFO", "✅ Surveillance réseau activée (Heuristique)")
            
            # 3. Upload Detector (Deep Packet Inspection)
            if SCAPY_AVAILABLE:
                self.upload_detector = FileUploadDetector(self.handle_upload_detection)
                self.upload_detector.start()
            else:
                self.log_message("INFO", "⚠️ DPI désactivé (installer scapy)")
            
            self.log_message("INFO", "="*80 + "\n")
            
        except Exception as e:
            self.log_message("CRITICAL", f"❌ ERREUR AU DÉMARRAGE: {e}")
            self.stop_monitoring()

    def stop_monitoring(self):
        self.monitoring = False
        
        if self.upload_detector:
            self.upload_detector.stop()
        
        if self.observer:
            try:
                self.observer.stop()
                self.observer.join(timeout=2)
            except Exception as e:
                self.log_message("INFO", f"⚠️ Erreur arrêt observer: {e}")
        
        self.btn_start.config(state="normal")
        self.btn_stop.config(state="disabled")
        self.status_label.config(text="● INACTIF", fg="#ff4757")
        
        self.log_message("INFO", "\n" + "="*80)
        self.log_message("INFO", "⏹ SURVEILLANCE ARRÊTÉE")
        self.log_message("INFO", "="*80)
        self.log_message("INFO", f"📊 Statistiques finales:")
        self.log_message("INFO", f"   • Alertes Fichiers: {self.alert_count['FILE']}")
        self.log_message("INFO", f"   • Alertes Réseau: {self.alert_count['NET']}")
        self.log_message("INFO", f"   • Uploads Détectés: {self.alert_count['UPLOAD']}")
        self.log_message("INFO", "="*80 + "\n")

    def save_logs(self):
        """Sauvegarde les logs et la liste des uploads"""
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            
            # Sauvegarder les logs
            log_filename = f"blue_detection_log_{timestamp}.txt"
            with open(log_filename, 'w', encoding='utf-8') as f:
                f.write("="*80 + "\n")
                f.write("BLUE DETECTION - RAPPORT D'ACTIVITÉ\n")
                f.write("="*80 + "\n")
                f.write(f"Généré le: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Alertes Fichiers: {self.alert_count['FILE']}\n")
                f.write(f"Alertes Réseau: {self.alert_count['NET']}\n")
                f.write(f"Uploads Détectés: {self.alert_count['UPLOAD']}\n")
                f.write("="*80 + "\n\n")
                f.write(self.log_area.get("1.0", tk.END))
            
            # Sauvegarder les uploads en JSON
            if self.uploaded_files:
                json_filename = f"uploads_detected_{timestamp}.json"
                with open(json_filename, 'w', encoding='utf-8') as f:
                    json.dump({
                        "timestamp": datetime.now().isoformat(),
                        "total_uploads": len(self.uploaded_files),
                        "uploads": self.uploaded_files
                    }, f, indent=2, ensure_ascii=False)
                
                messagebox.showinfo("Sauvegarde", 
                    f"✅ Fichiers sauvegardés:\n\n📄 {log_filename}\n📤 {json_filename}")
            else:
                messagebox.showinfo("Sauvegarde", f"✅ Logs sauvegardés:\n\n📄 {log_filename}")
            
            self.log_message("INFO", f"💾 Logs sauvegardés: {log_filename}")
            
        except Exception as e:
            messagebox.showerror("Erreur", f"❌ Impossible de sauvegarder:\n{e}")

    def on_closing(self):
        """Gestion propre de la fermeture"""
        if self.monitoring:
            if messagebox.askokcancel("Quitter", "La surveillance est active. Voulez-vous vraiment quitter ?"):
                self.stop_monitoring()
                self.destroy()
        else:
            self.destroy()

if __name__ == "__main__":
    app = BlueDetectionApp()
    app.mainloop()