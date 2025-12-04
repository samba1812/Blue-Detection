import sys
import os

# Ajoute le dossier courant au path pour assurer que les imports fonctionnent
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from ui.main_window import BlueDetectionApp

if __name__ == "__main__":
    app = BlueDetectionApp()
    app.mainloop()