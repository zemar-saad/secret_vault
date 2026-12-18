
import os

from secure_vault.crypto.key_management import (
    generate_rsa_keys,
    encrypt_aes_key,
    decrypt_aes_key,
)


def test_key_sharing():
    # Génération des clés RSA
    alice_private_key, alice_public_key = generate_rsa_keys()
    bob_private_key, bob_public_key = generate_rsa_keys()
    charlie_private_key, charlie_public_key = generate_rsa_keys()

    # Clé AES du fichier
    original_aes_key = os.urandom(32)

    # Alice partage la clé AES avec Bob et Charlie
    encrypted_key_bob = encrypt_aes_key(
        original_aes_key, bob_public_key
    )

    encrypted_key_charlie = encrypt_aes_key(
        original_aes_key, charlie_public_key
    )

    # Récupération par les destinataires
    bob_key = decrypt_aes_key(encrypted_key_bob, bob_private_key)
    charlie_key = decrypt_aes_key(
        encrypted_key_charlie, charlie_private_key
    )

    # Vérifications
    assert bob_key == original_aes_key
    assert charlie_key == original_aes_key
    assert bob_key == charlie_key
    assert encrypted_key_bob != encrypted_key_charlie
