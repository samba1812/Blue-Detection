import threading
import os
import re
from datetime import datetime

try:
    from scapy.all import sniff, IP, TCP, Raw, conf
    SCAPY_AVAILABLE = True
    conf.verb = 0
except ImportError:
    SCAPY_AVAILABLE = False

class FileUploadDetector:
    def __init__(self, callback):
        self.callback = callback
        self.active = False
        self.captured_files = set()
        
    def start(self):
        if not SCAPY_AVAILABLE:
            self.callback("[WARN] Scapy non installé - DPI désactivé")
            return
            
        self.active = True
        thread = threading.Thread(target=self._capture_loop, daemon=True)
        thread.start()
        self.callback("[INFO] ✅ Détection de noms de fichiers activée (DPI)")
    
    def stop(self):
        self.active = False
    
    def _capture_loop(self):
        try:
            sniff(
                filter="tcp and (port 80 or port 8080)",
                prn=self._analyze_packet,
                store=False,
                stop_filter=lambda x: not self.active
            )
        except PermissionError:
            self.callback("[ERROR] ❌ Privilèges administrateur requis pour la capture réseau")
        except Exception as e:
            self.callback(f"[ERROR] Erreur capture réseau: {e}")
    
    def _analyze_packet(self, packet):
        try:
            if packet.haslayer(TCP) and packet.haslayer(Raw):
                payload = bytes(packet[Raw].load)
                if b"POST " in payload or b"PUT " in payload:
                    host = "unknown"
                    if b"Host: " in payload:
                        host_start = payload.find(b"Host: ") + 6
                        host_end = payload.find(b"\r\n", host_start)
                        if host_end != -1:
                            host = payload[host_start:host_end].decode('utf-8', errors='ignore')
                    
                    if b"Content-Type: multipart/form-data" in payload or b"filename=" in payload:
                        filenames = self._extract_filenames(payload)
                        for filename in filenames:
                            file_key = f"{host}:{filename}"
                            if file_key not in self.captured_files:
                                self.captured_files.add(file_key)
                                alert_data = {
                                    "filename": filename,
                                    "destination": host,
                                    "timestamp": datetime.now().strftime("%H:%M:%S"),
                                    "size": len(payload)
                                }
                                self.callback(f"[UPLOAD] 📤 Fichier détecté: {filename} → {host}", alert_data)
        except Exception:
            pass
    
    def _extract_filenames(self, payload):
        filenames = []
        payload_str = payload.decode('utf-8', errors='ignore')
        pattern1 = r'filename="([^"]+)"'
        matches1 = re.findall(pattern1, payload_str)
        filenames.extend(matches1)
        pattern2 = r'filename=([^\r\n;]+)'
        matches2 = re.findall(pattern2, payload_str)
        filenames.extend([m.strip().strip('"') for m in matches2 if m.strip() not in matches1])
        return list(set([f for f in filenames if f and len(f) > 0]))