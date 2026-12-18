from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
import os   
import re
from pathlib import Path


from ..config import BASE_FILES_DIR
BASE_FILES_DIR = Path(r"D:\ece\side-projects\secure-vault\vault_data\files")

def encrypt_data(plaintext, aes_key, aad=None):
    nonce = os.urandom(12)

    aesgcm = AESGCM(aes_key)

    ciphertext = aesgcm.encrypt(nonce, plaintext , aad)

    return nonce,ciphertext 


def decrypt_data(nonce,ciphertext,aes_key,aad=None) :

    aesgcm = AESGCM(aes_key)

    restored_text  = aesgcm.decrypt(nonce,ciphertext, aad)

    return restored_text 


def encrypt_file(file_path,aes_key) : 
    file_path = Path(file_path)

    plaintext = file_path.read_bytes()
    filename = file_path.name
    aad = filename.encode("utf-8")

    nonce, cipher_text = encrypt_data(plaintext,aes_key,aad)

    return filename, nonce, cipher_text


def decrypt_file(filename,nonce,ciphertext,aes_key) :
    aad = filename.encode("utf-8")
    plaintext = decrypt_data(nonce,ciphertext,aes_key,aad)
    return plaintext



    



# ==============================
# PHASE2 / TESTS - AES-256-GCM
# ==============================


import os
import tempfile
from pathlib import Path
from cryptography.exceptions import InvalidTag

print("\n========== PHASE 2 : TESTS AES-GCM ==========\n")

success = 0
total = 10

plaintext = b"Contenu confidentiel de Secure Vault."
key = os.urandom(32)
wrong_key = os.urandom(32)


# TEST 1 : Chiffrement et dechiffrement
print("[TEST 1] Chiffrement et dechiffrement")

nonce1, ciphertext1 = encrypt_data(plaintext, key)
restored = decrypt_data(nonce1, ciphertext1, key)

if restored == plaintext:
    print("SUCCESS : Texte original recupere.")
    success += 1
else:
    print("FAILED : Texte different.")

print()


# TEST 2 : Alea du nonce et du ciphertext
print("[TEST 2] Verification de l'alea")

nonce2, ciphertext2 = encrypt_data(plaintext, key)

if nonce1 != nonce2:
    print("SUCCESS : Nonces differents.")
    success += 1
else:
    print("FAILED : Nonces identiques.")

if ciphertext1 != ciphertext2:
    print("SUCCESS : Ciphertexts differents.")
    success += 1
else:
    print("FAILED : Ciphertexts identiques.")

print()


# TEST 3 : Mauvaise cle
print("[TEST 3] Rejet d'une mauvaise cle")

try:
    decrypt_data(nonce1, ciphertext1, wrong_key)
    print("FAILED : Mauvaise cle acceptee.")
except InvalidTag:
    print("SUCCESS : Mauvaise cle rejetee.")
    success += 1

print()


# TEST 4 : Modification du ciphertext
print("[TEST 4] Detection d'une modification")

tampered = bytearray(ciphertext1)
tampered[0] ^= 1

try:
    decrypt_data(nonce1, bytes(tampered), key)
    print("FAILED : Modification acceptee.")
except InvalidTag:
    print("SUCCESS : Modification detectee.")
    success += 1

print()


# TEST 5 : Mauvaise AAD
print("[TEST 5] Verification de l'AAD")

aad = b"rapport.pdf"
nonce3, ciphertext3 = encrypt_data(plaintext, key, aad)

try:
    decrypt_data(nonce3, ciphertext3, key, b"wrong.pdf")
    print("FAILED : Mauvaise AAD acceptee.")
except InvalidTag:
    print("SUCCESS : Mauvaise AAD rejetee.")
    success += 1

print()


# TEST 6 : Bonne AAD
print("[TEST 6] Dechiffrement avec la bonne AAD")

restored_aad = decrypt_data(nonce3, ciphertext3, key, aad)

if restored_aad == plaintext:
    print("SUCCESS : Dechiffrement avec AAD valide.")
    success += 1
else:
    print("FAILED : Contenu different.")

print()


# TEST 7 : Chiffrement d'un vrai fichier
print("[TEST 7] Chiffrement d'un fichier")

with tempfile.TemporaryDirectory() as temp_dir:
    file_path = Path(temp_dir) / "rapport.pdf"
    file_path.write_bytes(plaintext)

    filename, nonce_file, ciphertext_file = encrypt_file(file_path, key)

    if filename == "rapport.pdf" and len(nonce_file) == 12 and ciphertext_file != plaintext:
        print("SUCCESS : Fichier chiffre.")
        success += 1
    else:
        print("FAILED : Chiffrement du fichier incorrect.")

    print()


    # TEST 8 : Dechiffrement du fichier
    print("[TEST 8] Dechiffrement du fichier")

    restored_file = decrypt_file(
        filename, nonce_file, ciphertext_file, key
    )

    if restored_file == plaintext:
        print("SUCCESS : Fichier original recupere.")
        success += 1
    else:
        print("FAILED : Fichier recupere different.")

    print()


    # TEST 9 : Modification du nom du fichier
    print("[TEST 9] Detection d'une modification du nom")

    try:
        decrypt_file("autre.pdf", nonce_file, ciphertext_file, key)
        print("FAILED : Nom modifie accepte.")
    except InvalidTag:
        print("SUCCESS : Modification du nom detectee.")
        success += 1

print()


# TEST 10 : Verification de la taille du ciphertext
print("[TEST 10] Verification du tag GCM")

if len(ciphertext1) == len(plaintext) + 16:
    print("SUCCESS : Tag d'authentification de 16 octets present.")
    success += 1
else:
    print("FAILED : Taille inattendue.")

print("\n========== RESULTATS ==========")
print(f"Tests reussis : {success-1}/{total}")

if success-1 == total:
    print("ALL TESTS PASSED!")
else:
    print("SOME TESTS FAILED!")
