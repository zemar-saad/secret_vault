import os
import uuid
import base64

from pathlib import Path

from .users import get_user_keys, unlock_user_private_keys

from .crypto.encryption import encrypt_file, decrypt_file
from .crypto.key_management import encrypt_aes_key, decrypt_aes_key
from .crypto.signatures import sign_metadata, verify_signature

from .storage.file_manager import (
    store_encrypted_file,
    get_file,
    list_files
)

from .audit.integrity import log_operation, verify_log



def add_file(file_path, members, user_id, password, hmac_key, log_path):

    # 1. Récupération des clés de l'utilisateur
    (
        public_key_sign,
        public_key_chif,
        protected_private_key_sign,
        protected_private_key_chif
    ) = get_user_keys(user_id)

    # 2. Déverrouillage des clés privées
    private_key_sign, private_key_chif = unlock_user_private_keys(
        protected_private_key_sign,
        protected_private_key_chif,
        password
    )

    # 3. Génération de la clé AES-256
    aes_key = os.urandom(32)

    # 4. Chiffrement du fichier
    filename, nonce, encrypted_content = encrypt_file(
        file_path,
        aes_key
    )

    # 5. Génération d'un identifiant unique
    file_id = uuid.uuid4().hex

    # 6. Ajout automatique du propriétaire aux membres
    members = list(dict.fromkeys([user_id] + list(members)))

    # 7. Partage de la clé AES avec les membres
    encrypted_aes_keys = {}

    for member_id in members:

        (
            member_public_key_sign,
            member_public_key_chif,
            member_protected_private_key_sign,
            member_protected_private_key_chif
        ) = get_user_keys(member_id)

        member_encrypted_aes_key = encrypt_aes_key(
            aes_key,
            member_public_key_chif
        )

        encrypted_aes_keys[member_id] = base64.b64encode(
            member_encrypted_aes_key
        ).decode("utf-8")

    # 8. Construction des métadonnées
    metadata = {
        "file_id": file_id,
        "filename": filename,
        "owner": user_id,
        "members": members,
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "encrypted_aes_keys": encrypted_aes_keys,
        "ciphertext": base64.b64encode(encrypted_content).decode("utf-8")
    }

    # 9. Signature des métadonnées
    signature = sign_metadata(metadata, private_key_sign)

    metadata["signature"] = base64.b64encode(
        signature
    ).decode("utf-8")

    # 10. Vérification du journal avant modification
    if not verify_log(log_path, hmac_key):
        raise ValueError("Journal compromis.")

    # 11. Stockage du fichier et des métadonnées
    store_encrypted_file(
        file_id,
        encrypted_content,
        metadata
    )

    # 12. Journalisation
    log_operation(
        log_path,
        hmac_key,
        user_id,
        "ADD_FILE",
        file_id
    )

    return file_id



def read_file(user_id, password, file_id, destination_path, hmac_key, log_path):

    # 1. Vérification du journal
    if not verify_log(log_path, hmac_key):
        raise ValueError("Journal compromis.")

    # 2. Récupération du fichier
    stored_file_id, metadata, encrypted_content = get_file(file_id)

    # 3. Vérification des droits d'accès
    if user_id not in metadata["members"]:
        raise PermissionError("Accès refusé.")

    # 4. Vérification de la cohérence du contenu stocké
    ciphertext = base64.b64decode(
        metadata["ciphertext"],
        validate=True
    )

    if ciphertext != encrypted_content:
        raise ValueError("Contenu chiffré modifié.")

    # 5. Récupération de la clé publique de signature du propriétaire
    owner = metadata["owner"]

    (
        owner_public_key_sign,
        owner_public_key_chif,
        owner_protected_private_key_sign,
        owner_protected_private_key_chif
    ) = get_user_keys(owner)

    # 6. Vérification de la signature
    signature = base64.b64decode(
        metadata["signature"],
        validate=True
    )

    signed_metadata = {
        key: value
        for key, value in metadata.items()
        if key != "signature"
    }

    if not verify_signature(
        signed_metadata,
        signature,
        owner_public_key_sign
    ):
        raise ValueError("Signature invalide.")

    # 7. Récupération des clés de l'utilisateur
    (
        public_key_sign,
        public_key_chif,
        protected_private_key_sign,
        protected_private_key_chif
    ) = get_user_keys(user_id)

    # 8. Déverrouillage de sa clé privée de chiffrement
    private_key_sign, private_key_chif = unlock_user_private_keys(
        protected_private_key_sign,
        protected_private_key_chif,
        password
    )

    # 9. Récupération de sa clé AES chiffrée
    encrypted_aes_key = base64.b64decode(
        metadata["encrypted_aes_keys"][user_id],
        validate=True
    )

    # 10. Déchiffrement de la clé AES avec RSA-OAEP
    aes_key = decrypt_aes_key(
        encrypted_aes_key,
        private_key_chif
    )

    # 11. Récupération du nonce
    nonce = base64.b64decode(
        metadata["nonce"],
        validate=True
    )

    # 12. Déchiffrement du fichier avec AES-GCM
    plaintext = decrypt_file(
        metadata["filename"],
        nonce,
        encrypted_content,
        aes_key
    )

    # 13. Écriture du fichier restauré
    destination_path = Path(destination_path)
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    destination_path.write_bytes(plaintext)

    # 14. Journalisation
    log_operation(
        log_path,
        hmac_key,
        user_id,
        "READ_FILE",
        file_id
    )

    return destination_path



def list_accessible_files(user_id):

    accessible_files = []

    for file_id in list_files():

        try:
            stored_file_id, metadata, encrypted_content = get_file(file_id)

            if user_id in metadata["members"]:
                accessible_files.append({
                    "file_id": file_id,
                    "filename": metadata["filename"],
                    "owner": metadata["owner"]
                })

        except (OSError, ValueError, KeyError):
            continue

    return accessible_files
