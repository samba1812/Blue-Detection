🔵 Blue Detection - Advanced Data Exfiltration Guard
Blue Detection est un outil de défense (Blue Team) conçu pour détecter en temps réel les tentatives d'exfiltration de données sur un poste de travail. Il combine l'analyse heuristique du trafic réseau, la surveillance du système de fichiers et l'inspection profonde des paquets (DPI) pour identifier les comportements suspects.
🛡️ Fonctionnalités Principales
1. 🌐 Analyse Heuristique Réseau
Détecte les anomalies de volume sortant (Upload) selon deux modèles :
Short Window (5s) : Détecte les pics violents (ex: envoi rapide d'un fichier ZIP).
Long Window (60s) : Détecte l'exfiltration "Low & Slow" (fuite de données lente et soutenue).
2. 📂 Surveillance Fichiers (Watchdog)
Surveille en temps réel les dossiers critiques (Documents, Bureau, etc.) :
Détection de création, modification et suppression de fichiers.
Alerte "Contenu Sensible" : Analyse les noms de fichiers pour détecter des mots-clés critiques (password, secret, key, confid, etc.) ou des extensions sensibles (.pem, .kdbx).
3. 📤 Deep Packet Inspection (DPI)
Utilise Scapy pour analyser les paquets HTTP non chiffrés :
Intercepte les requêtes POST et PUT.
Extrait et affiche le nom du fichier en cours d'upload et sa destination.
4. 🖥️ Interface Graphique (GUI)
Tableau de bord sombre (Dark Mode) moderne.
Logs en temps réel avec code couleur (Critique/Info/Réseau).
Statistiques d'alertes.
Exportation des rapports en .txt et .json.
📦 Installation
Prérequis
Python 3.8 ou supérieur.
Sur Windows : Vous devez installer Npcap (nécessaire pour Scapy) en cochant l'option "Install Npcap in WinPcap API-compatible Mode".
Sur Linux : Vous devez avoir tcpdump installé.
Étapes
Clonez le dépôt :
git clone [https://github.com/VOTRE_USERNAME/BlueDetection.git](https://github.com/VOTRE_USERNAME/BlueDetection.git)
cd BlueDetection


Installez les dépendances :
pip install -r requirements.txt


🚀 Utilisation
Pour lancer l'application, exécutez le fichier principal :
python main.py


⚠️ Note Importante : Pour que la fonctionnalité de détection d'upload (Scapy) et l'analyse des processus fonctionnent correctement, le script doit être lancé avec des privilèges Administrateur (Windows) ou Root (Linux).
🏗️ Structure du Projet
L'architecture est modulaire pour faciliter la maintenance :
BlueDetection/
│
├── main.py                   # Point d'entrée de l'application
├── requirements.txt          # Liste des dépendances Python
│
├── ui/                       # Interface Graphique
│   ├── __init__.py
│   └── main_window.py        # Code de la fenêtre Tkinter
│
└── detectors/                # Moteurs de détection
    ├── __init__.py
    ├── network_monitor.py    # Logique heuristique (Volume/Débit)
    ├── file_monitor.py       # Surveillance Watchdog
    └── upload_monitor.py     # Capture de paquets (Scapy)


🧪 Scénarios de Test
Pour vérifier que l'outil fonctionne :
Test Fichier : Créez un fichier nommé passwords.txt dans le dossier surveillé.
Résultat : Alerte CRITIQUE (Rouge) dans les logs.
Test Réseau : Lancez un test de débit (SpeedTest) ou uploadez une vidéo.
Résultat : Alerte RÉSEAU (Rouge) indiquant un pic d'upload.
Test Upload (HTTP) : Utilisez un site de test HTTP pour uploader un fichier.
Résultat : Notification UPLOAD (Bleu) avec le nom du fichier intercepté.
⚠️ Avertissement
Cet outil est développé à des fins éducatives et de défense (Blue Team). Il ne doit être utilisé que sur des systèmes dont vous êtes propriétaire ou pour lesquels vous avez une autorisation explicite. L'auteur décline toute responsabilité en cas d'utilisation abusive.
🤝 Contribution
Les contributions sont les bienvenues ! N'hésitez pas à ouvrir une "Issue" ou à proposer une "Pull Request".
