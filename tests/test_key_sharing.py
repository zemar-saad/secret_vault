
import os

from secure_vault.crypto.key_management import (
    generate_rsa_keys,
    encrypt_aes_key,
    decrypt_aes_key,
)


# ==========================================
# 1. Génération des clés des utilisateurs
# ==========================================

alice_private_key, alice_public_key = generate_rsa_keys()
bob_private_key, bob_public_key = generate_rsa_keys()
charlie_private_key, charlie_public_key = generate_rsa_keys()

# Génération de la clé AES du fichier
original_aes_key = os.urandom(32)


# ==========================================
# 2. Partage de la clé AES par Alice
# ==========================================

encrypted_aes_key_for_bob = encrypt_aes_key(
    original_aes_key, bob_public_key
)

encrypted_aes_key_for_charlie = encrypt_aes_key(
    original_aes_key, charlie_public_key
)


# ==========================================
# 3. Récupération par les destinataires
# ==========================================

bob_recovered_aes_key = decrypt_aes_key(
    encrypted_aes_key_for_bob, bob_private_key
)

charlie_recovered_aes_key = decrypt_aes_key(
    encrypted_aes_key_for_charlie, charlie_private_key
)


# ==========================================
# 4. Tests
# ==========================================

print("\n========== TESTS : PARTAGE DES CLÉS AES ==========\n")

print(
    "Bob récupère la clé AES :",
    bob_recovered_aes_key == original_aes_key
)

print(
    "Charlie récupère la clé AES :",
    charlie_recovered_aes_key == original_aes_key
)

print(
    "Bob et Charlie possèdent la même clé AES :",
    bob_recovered_aes_key == charlie_recovered_aes_key
)

print(
    "Les clés AES chiffrées sont différentes :",
    encrypted_aes_key_for_bob != encrypted_aes_key_for_charlie
)

print("\n========== FIN DES TESTS ==========")
