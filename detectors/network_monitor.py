import psutil
import time
from collections import deque

class NetworkHeuristicDetector:
    """
    Analyse le trafic sortant (Upload) selon deux fenêtres de temps.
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
        if len(self.history) < 2:
            return 0
        
        start_bytes = None
        for ts, bytes_val in self.history:
            if now - ts <= window_seconds:
                if start_bytes is None:
                    start_bytes = bytes_val
        
        if start_bytes is None:
            start_bytes = self.history[0][1]
        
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