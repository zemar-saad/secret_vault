from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
import os   

def encrypt_data(plaintext, aes_key, aad=None):
    nonce = os.urandom(12)

    aesgcm = AESGCM(aes_key)

    ciphertext = aesgcm.encrypt(nonce, plaintext , aad)

    return nonce,ciphertext 

def decrypt_data(nonce,ciphertext,aes_key,aad=None) :

    aesgcm = AESGCM(aes_key)

    restored_text  = aesgcm.decrypt(nonce,ciphertext, aad)

    return restored_text 





# ==============================
# TESTS - AES-256-GCM
# ==============================

import os
from cryptography.exceptions import InvalidTag

print("\n========== PHASE 2 : TESTS AES-GCM ==========\n")

plaintext = b"saad"
key = os.urandom(32)
wrong_key = os.urandom(32)

success = 0
total = 6


# TEST 1 : Chiffrement et déchiffrement
print("[TEST 1] Chiffrement et déchiffrement")

nonce1, ciphertext1 = encrypt_data(plaintext, key)
restored = decrypt_data(nonce1, ciphertext1, key)

if restored == plaintext:
    print("SUCCESS : Le texte original a été récupéré.")
    success += 1
else:
    print("FAILED : Le texte récupéré est différent.")

print()


# TEST 2 : Aléa du nonce et du ciphertext
print("[TEST 2] Vérification de l'aléa")

nonce2, ciphertext2 = encrypt_data(plaintext, key)

if nonce1 != nonce2:
    print("SUCCESS : Les deux nonces sont différents.")
    success += 1
else:
    print("FAILED : Les nonces sont identiques.")

if ciphertext1 != ciphertext2:
    print("SUCCESS : Les deux ciphertexts sont différents.")
    success += 1
else:
    print("FAILED : Les ciphertexts sont identiques.")

print()


# TEST 3 : Déchiffrement avec une mauvaise clé
print("[TEST 3] Rejet d'une mauvaise clé")

try:
    decrypt_data(nonce1, ciphertext1, wrong_key)
    print("FAILED : Une mauvaise clé a été acceptée.")
except InvalidTag:
    print("SUCCESS : La mauvaise clé a été rejetée.")
    success += 1

print()


# TEST 4 : Détection d'une modification du ciphertext
print("[TEST 4] Vérification de l'intégrité")

tampered_ciphertext = bytearray(ciphertext1)
tampered_ciphertext[0] ^= 1
tampered_ciphertext = bytes(tampered_ciphertext)

try:
    decrypt_data(nonce1, tampered_ciphertext, key)
    print("FAILED : Le ciphertext modifié a été accepté.")
except InvalidTag:
    print("SUCCESS : La modification du ciphertext a été détectée.")
    success += 1

print()


# TEST 5 : Vérification de l'AAD
print("[TEST 5] Vérification de l'authentification de l'AAD")

aad = b"secure-vault-metadata"

nonce3, ciphertext3 = encrypt_data(plaintext, key, aad)

try:
    decrypt_data(nonce3, ciphertext3, key, b"wrong-metadata")
    print("FAILED : Un AAD incorrect a été accepté.")
except InvalidTag:
    print("SUCCESS : Le changement d'AAD a été détecté.")
    success += 1

print()


# TEST 6 : Vérification du déchiffrement avec le bon AAD
print("[TEST 6] Déchiffrement avec le bon AAD")

restored_aad = decrypt_data(nonce3, ciphertext3, key, aad)

if restored_aad == plaintext:
    print("SUCCESS : Le déchiffrement avec le bon AAD fonctionne.")
    success += 1
else:
    print("FAILED : Le texte récupéré est incorrect.")

print("\n========== RÉSULTATS ==========")
print(f"Tests réussis : {success-1}/{total}")

if success-1 == total: # car test2 composé de deux test donc 7 test reussi 
    print("ALL TESTS PASSED!")
else:
    print("SOME TESTS FAILED!")
