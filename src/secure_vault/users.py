import base64
import json
from cryptography.exceptions import InvalidTag
from .crypto.key_management import (
    generate_rsa_keys,
    export_private_key,
    export_public_key,
    load_public_key,
    load_private_key,
    protect_private_key,
    unprotect_private_key
)

from pathlib import Path

import re
from .config import BASE_USERS_DIR
#BASE_USERS_DIR = Path(r"D:\ece\side-projects\secure-vault\vault_data\users")


def encode_protected_key(protected_key) : 
    salt, nonce, ciphertext = protected_key
    data = {
    "salt": base64.b64encode(salt).decode("utf-8"),
    "nonce":base64.b64encode(nonce).decode("utf-8"),
    "ciphertext":base64.b64encode(ciphertext).decode("utf-8") 
    }

    return data


def decode_protected_key(data) : 
    salt = base64.b64decode(data["salt"])
    nonce = base64.b64decode(data["nonce"])
    ciphertext = base64.b64decode(data["ciphertext"])

    return salt, nonce, ciphertext
    

def register_user(user_id: str, password):
    # 1. Validation stricte du format de user_id (bloque '/', '\', '..', etc.)
    if not isinstance(user_id, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{3,32}", user_id):
        raise ValueError(f"Format de user_id invalide : '{user_id}'")

    # 2. Protection Path Traversal via résolution du chemin réel
    base_dir = BASE_USERS_DIR.resolve()
    directory = (base_dir / user_id).resolve()

    if directory.parent != base_dir:
        raise ValueError("Tentative de Path Traversal détectée.")

    # 3. Création du dossier (lève FileExistsError si l'utilisateur existe déjà)
    try:
        directory.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        print(f"Erreur : l'utilisateur '{user_id}' existe déjà.")
        return

    # 4. Génération et protection des clés
    private_key_sign, public_key_sign = generate_rsa_keys()
    private_key_chif, public_key_chif = generate_rsa_keys()

    pem_prive_sign = export_private_key(private_key_sign)
    pem_prive_chif = export_private_key(private_key_chif)

    pem_public_sign = export_public_key(public_key_sign)
    pem_public_chif = export_public_key(public_key_chif)

    protected_private_key_sign = protect_private_key(pem_prive_sign, password)
    protected_private_key_chif = protect_private_key(pem_prive_chif, password)


    data_sign = encode_protected_key(protected_private_key_sign)
    data_chif = encode_protected_key(protected_private_key_chif)

    # 5. stockage de fichiers 
    with open(directory / "protected_private_key_sign.json", "w" ) as file :
        json.dump(data_sign,file, indent=4)

    with open(directory / "protected_private_key_chif.json", "w") as file : 
        json.dump(data_chif,file,indent=4)


    (directory / "pem_public_sign.pem").write_bytes(pem_public_sign)

    (directory / "pem_public_chif.pem").write_bytes(pem_public_chif)


def get_user_keys(user_id):
    directory = BASE_USERS_DIR / user_id

    if not directory.is_dir():
        raise FileNotFoundError(f"Utilisateur '{user_id}' introuvable.")

    with open(directory / "protected_private_key_sign.json", "r") as file:
        protected_private_key_sign = json.load(file)

    with open(directory / "protected_private_key_chif.json", "r") as file:
        protected_private_key_chif = json.load(file)

    pem_public_sign = (directory / "pem_public_sign.pem").read_bytes()
    pem_public_chif = (directory / "pem_public_chif.pem").read_bytes()

    public_key_sign = load_public_key(pem_public_sign)
    public_key_chif = load_public_key(pem_public_chif)

    return (
        public_key_sign,
        public_key_chif,
        protected_private_key_sign,
        protected_private_key_chif
    )


def unlock_user_private_keys(protected_private_key_sign,protected_private_key_chif,password) : 
    protected_private_key_sign = decode_protected_key(protected_private_key_sign)
    protected_private_key_chif = decode_protected_key(protected_private_key_chif)
    
    unprotected_private_key_sign = unprotect_private_key(protected_private_key_sign , password)
    unprotected_private_key_chif = unprotect_private_key(protected_private_key_chif,password)

    private_key_sign = load_private_key(unprotected_private_key_sign)
    private_key_chif = load_private_key(unprotected_private_key_chif)

    return private_key_sign, private_key_chif

if __name__ == "__main__":

    import json
    from cryptography.hazmat.primitives import serialization

    print("\n========== TESTS : REGISTER USER ==========\n")

    user_id = "charlie"
    password = b"TestPassword123!"

    directory = BASE_USERS_DIR / user_id

    # TEST 1 : Inscription
    print("[TEST 1] Inscription de bob")

    register_user(user_id, password)

    success = (directory / "pem_public_sign.pem").exists() \
        and (directory / "pem_public_chif.pem").exists() \
        and (directory / "protected_private_key_sign.json").exists() \
        and (directory / "protected_private_key_chif.json").exists()

    print("Création des 4 fichiers :", "SUCCESS" if success else "FAILED")

    # TEST 2 : ENCODAGE / DECODAGE
    print("\n[TEST 2] Vérification encodage et decodage")
    protected_key = protect_private_key(b"private key test", b"TestPassword123!")

    encoded = encode_protected_key(protected_key)
    decoded = decode_protected_key(encoded)

    print("Salt identique :", protected_key[0] == decoded[0])
    print("Nonce identique :", protected_key[1] == decoded[1])
    print("Ciphertext identique :", protected_key[2] == decoded[2])

    # TEST 3 : Chargement des clés publiques
    print("\n[TEST 3] Vérification des clés publiques")

    public_sign = serialization.load_pem_public_key(
        (directory / "pem_public_sign.pem").read_bytes()
    )

    public_chif = serialization.load_pem_public_key(
        (directory / "pem_public_chif.pem").read_bytes()
    )

    success = public_sign is not None and public_chif is not None

    print("Chargement des deux clés publiques :", "SUCCESS" if success else "FAILED")

    # TEST 4 : Structure des fichiers JSON
    print("\n[TEST 4] Vérification des clés privées protégées")

    with open(directory / "protected_private_key_sign.json", "r") as file:
        data_sign = json.load(file)

    with open(directory / "protected_private_key_chif.json", "r") as file:
        data_chif = json.load(file)

    expected_fields = {"salt", "nonce", "ciphertext"}

    success = (
        set(data_sign.keys()) == expected_fields
        and set(data_chif.keys()) == expected_fields
    )

    print("Structure JSON correcte :", "SUCCESS" if success else "FAILED")

    # TEST 5 : Protection des clés privées
    print("\n[TEST 5] Vérification de l'absence de clés privées en clair")

    success = (
        b"BEGIN PRIVATE KEY" not in (directory / "protected_private_key_sign.json").read_bytes()
        and b"BEGIN PRIVATE KEY" not in (directory / "protected_private_key_chif.json").read_bytes()
    )

    print("Aucune clé privée PEM en clair :", "SUCCESS" if success else "FAILED")

    # TEST 6 : Refus d'un doublon
    print("\n[TEST 6] Tentative de réinscription de bob")

    register_user(user_id, password)

    success = (
        (directory / "pem_public_sign.pem").exists()
        and (directory / "pem_public_chif.pem").exists()
    )

    print("Dossier existant conservé :", "SUCCESS" if success else "FAILED")


    # TEST 7 : Affichage des 6 cle 
    print("\n[TEST 7] Récupération des clés de l'utilisateur")

    public_sign, public_chif, private_sign, private_chif = get_user_keys(user_id)

    restored_private_sign , restored_private_chif = unlock_user_private_keys(private_sign, private_chif,password)

    print("Clé publique de signature récupérée :", public_sign is not None)
    print("Clé publique de chiffrement récupérée :", public_chif is not None)
    print("Clé privée de signature protégée récupérée :", private_sign is not None)
    print("Clé privée de chiffrement protégée récupérée :", private_chif is not None)

    print("Clé privée de chiffrement unprotégée récupérée :", restored_private_sign is not None)
    print("Clé privée de chiffrement unprotégée récupérée :", restored_private_chif is not None)

    print("\n[TEST 8] Rejet d'un mauvais mot de passe")

    try:
        unlock_user_private_keys(private_sign, private_chif, b"WrongPassword123!")
        print("ECHEC : mauvais mot de passe accepté")
    except InvalidTag:
        print("SUCCESS : mauvais mot de passe rejeté par AES-GCM")


    print("\n========== FIN DES TESTS ==========")