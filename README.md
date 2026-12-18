# Secure Vault

**Application Python de stockage et de partage sécurisé de fichiers**

Secure Vault est une application de démonstration développée en Python qui met en œuvre plusieurs mécanismes cryptographiques pour assurer la confidentialité, l'intégrité et le partage contrôlé de fichiers entre utilisateurs.

Le projet utilise le chiffrement hybride : AES-GCM protège les fichiers tandis que RSA-OAEP permet de partager les clés de chiffrement avec les utilisateurs autorisés.

L'application dispose d'une interface graphique développée avec CustomTkinter et d'un environnement Docker permettant de la lancer sans installer manuellement Python et ses dépendances.

## 1. Fonctionnalités

- Création et gestion de comptes utilisateurs.
- Génération et gestion de clés RSA.
- Protection des clés privées avec Scrypt et AES-GCM.
- Chiffrement et déchiffrement de fichiers avec AES-256-GCM.
- Partage sécurisé des clés AES avec RSA-OAEP.
- Contrôle des accès aux fichiers.
- Signatures numériques avec RSA-PSS.
- Journal d'audit avec vérification d'intégrité HMAC-SHA-256.
- Interface graphique avec CustomTkinter.
- Déploiement avec Docker Compose.

## 2. Technologies utilisées

| Technologie | Utilisation |
|---|---|
| Python 3 | Langage principal |
| cryptography | Opérations cryptographiques |
| AES-256-GCM | Chiffrement et authentification des fichiers |
| RSA-OAEP | Protection et partage des clés AES |
| RSA-PSS | Signatures numériques |
| Scrypt | Dérivation de clés à partir des mots de passe |
| HMAC-SHA-256 | Vérification de l'intégrité du journal |
| CustomTkinter | Interface graphique |
| Docker | Conteneurisation |
| Docker Compose | Orchestration du conteneur |
| Xvfb | Écran graphique virtuel |
| x11vnc / noVNC | Accès à l'interface graphique depuis un navigateur |
| pytest | Tests automatisés |

## 3. Architecture du projet

```text
secure-vault/
│
├── src/
│   └── secure_vault/
│       ├── __init__.py
│       ├── config.py
│       ├── gui.py
│       ├── main.py
│       ├── users.py
│       ├── vault.py
│       │
│       ├── crypto/
│       │   ├── encryption.py
│       │   ├── key_management.py
│       │   └── signatures.py
│       │
│       ├── storage/
│       │   └── file_manager.py
│       │
│       ├── audit/
│       │   └── integrity.py
│       │
│       └── attacks/
│
├── tests/
│   ├── test_vault.py
│   ├── test_key_sharing.py
│   ├── test_integrity.py
│   ├── test_encryption.py
│   └── test_revocation.py
│
├── vault_data/
│
├── Dockerfile
├── docker-compose.yml
├── docker-entrypoint.sh
├── .dockerignore
├── .gitignore
├── requirements.txt
└── README.md
```

## 4. Architecture cryptographique

### 4.1 Chiffrement des fichiers

Chaque fichier est chiffré avec AES-256-GCM.

Une clé AES de 256 bits et un nonce de 12 octets sont générés pour le chiffrement. Le nonce est conservé avec les données chiffrées afin de permettre leur récupération.

AES-GCM assure la confidentialité et l'authentification du contenu. Des données associées (AAD) peuvent également être utilisées pour authentifier certaines métadonnées sans les chiffrer.

### 4.2 Partage des fichiers

Le partage repose sur un mécanisme de chiffrement hybride :

1. Le fichier est chiffré avec une clé AES.
2. La clé AES est chiffrée avec la clé publique RSA de chaque utilisateur autorisé.
3. Chaque utilisateur utilise sa clé privée pour récupérer la clé AES qui lui est destinée.
4. Le fichier peut ensuite être déchiffré avec cette clé.

RSA-OAEP utilise SHA-256 et MGF1 avec SHA-256.

### 4.3 Protection des clés privées

Les clés privées RSA sont protégées à partir du mot de passe utilisateur.

Scrypt permet de dériver une clé de protection. Cette clé est ensuite utilisée avec AES-GCM pour chiffrer la clé privée.

Un mauvais mot de passe entraîne l'échec de l'authentification AES-GCM lors de la récupération de la clé.

### 4.4 Signatures numériques

RSA-PSS permet de signer des données et de vérifier leur authenticité.

Les paramètres utilisés sont SHA-256, MGF1 avec SHA-256 et `padding.PSS.MAX_LENGTH`.

### 4.5 Intégrité du journal

Le journal d'audit utilise HMAC-SHA-256 afin de détecter les modifications non autorisées de ses entrées.

## 5. Installation et lancement

### Prérequis

Pour exécuter l'application directement :

- Python 3.
- pip.
- Les dépendances définies dans `requirements.txt`.

Pour utiliser la version conteneurisée :

- Docker Desktop ou Docker Engine.
- Docker Compose.

### Option A — Lancement avec Docker Compose (recommandé)

Aucune installation locale de Python ou de ses dépendances n'est nécessaire.

**1. Récupérer le projet**

```bash
git clone <URL_DU_DEPOT>
cd secure-vault
```

**2. Construire et démarrer l'application**

```bash
docker compose up -d --build
```

**3. Accéder à l'interface graphique**

Ouvrir l'adresse suivante dans un navigateur :

http://localhost:6080/vnc.html

Cliquer sur **Connect** pour accéder à l'interface graphique Secure Vault.

**4. Consulter les journaux**

```bash
docker compose logs -f
```

**5. Arrêter l'application**

```bash
docker compose down
```

Le volume Docker nommé `vault_data` conserve les données entre les arrêts et les redémarrages du conteneur.

Pour supprimer également les données persistantes :

```bash
docker compose down -v
```

Attention : cette dernière commande supprime le volume et les données qu'il contient.

### Option B — Lancement local avec Python

**1. Créer un environnement virtuel**

Windows :

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

Linux :

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**2. Installer les dépendances**

```bash
pip install -r requirements.txt
```

**3. Configurer le chemin des modules**

Windows PowerShell :

```powershell
$env:PYTHONPATH = "src"
```

Linux :

```bash
export PYTHONPATH=src
```

**4. Lancer l'interface graphique**

```bash
python -m secure_vault.gui
```

## 6. Stockage des données

La configuration centralisée du projet utilise la variable d'environnement `VAULT_DATA_DIR`.

En exécution locale, les données sont stockées dans le répertoire `vault_data/` du projet par défaut.

Dans Docker, la variable est configurée sur `/data`.

Le fichier `docker-compose.yml` monte un volume Docker nommé sur ce répertoire :

```yaml
volumes:
  - vault_data:/data
```

Cela permet de conserver les comptes, les fichiers chiffrés et les données d'audit même lorsque le conteneur est arrêté ou recréé.

Les données sont donc indépendantes du cycle de vie du conteneur.

## 7. Tests

Le projet utilise pytest pour automatiser les vérifications.

Pour exécuter les tests sous Windows PowerShell :

```powershell
$env:PYTHONPATH = "src"
python -m pytest tests -v
```

Les tests couvrent notamment :

- Le chiffrement et le déchiffrement des fichiers.
- Le partage des clés AES entre plusieurs utilisateurs.
- La récupération des clés protégées.
- Le contrôle d'accès.
- La détection des modifications du journal d'audit.

Les tests de révocation et les autres scénarios encore en développement ne doivent pas être considérés comme validés tant qu'ils ne passent pas effectivement.

## 8. Sécurité et limites

Secure Vault est un projet pédagogique destiné à démontrer l'utilisation de primitives cryptographiques dans une application de partage de fichiers.

Plusieurs précautions sont importantes :

- Ne jamais publier de clés privées, de mots de passe ou de données personnelles réelles.
- Utiliser uniquement des comptes et fichiers de démonstration.
- Protéger les volumes Docker contenant les données du coffre.
- Ne pas exposer directement le service VNC/noVNC sur un réseau non fiable.

La configuration actuelle du serveur VNC utilise `-nopw` et l'accès HTTP est limité à l'interface locale via `127.0.0.1`. Cette configuration est adaptée à une démonstration locale, mais ne constitue pas une configuration de production.

La révocation des accès, le renforcement de la gestion des secrets et l'intégration de mécanismes de cryptographie post-quantique constituent des pistes d'amélioration.

## 9. Références

- Python : https://docs.python.org/3/
- Cryptography : https://cryptography.io/
- AES — NIST FIPS 197 : https://csrc.nist.gov/pubs/fips/197/final
- RSA — NIST FIPS 186-5 : https://csrc.nist.gov/pubs/fips/186-5/final
- NIST Post-Quantum Cryptography : https://csrc.nist.gov/projects/post-quantum-cryptography
- Docker : https://docs.docker.com/
- pytest : https://docs.pytest.org/



---

**Secure Vault — Projet pédagogique de cryptographie**