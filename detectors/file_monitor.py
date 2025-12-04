import time
from watchdog.events import FileSystemEventHandler

class FileEventHandler(FileSystemEventHandler):
    def __init__(self, callback_func):
        self.callback = callback_func
        self.last_events = {}  # Pour éviter les doublons

    def _should_process(self, path):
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