from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
import os   

def generate_rsa_keys () :

    cle_prive = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072,
    )

    cle_public = cle_prive.public_key()



    print("Clés générées avec succès !")

    return cle_prive, cle_public

def export_private_key(cle_prive):
    pem_private = cle_prive.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption()
    )

    return  pem_private

def export_public_key(cle_public):
    pem_public = cle_public.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    return  pem_public




def load_private_key(pem_private) :
    cle_prive = serialization.load_pem_private_key(pem_private,password=None)

    return cle_prive

def load_public_key(pem_public):
    cle_public = serialization.load_pem_public_key(pem_public)

    return cle_public 





def encrypt_aes_key(aes_key, public_key):
    encrypted_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return encrypted_key

def decrypt_aes_key(aes_key, private_key):
    decrypted_key = private_key.decrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return decrypted_key


def derive_key(password, salt) : 
    kdf = Scrypt(
        salt=salt,
        length=32,
        n=2**14,
        r=8,
        p=1
    )
    key = kdf.derive(password)

    return key


def protect_private_key(pem_private, password):
    salt = os.urandom(16)
    nonce = os.urandom(12)

    derived_key = derive_key(password, salt)
    aesgcm = AESGCM(derived_key)

    encrypted_private_key = aesgcm.encrypt(nonce, pem_private, None)

    return salt, nonce, encrypted_private_key


def unprotect_private_key(blob, password):
    salt, nonce, encrypted_private_key = blob

    derived_key = derive_key(password, salt)
    aesgcm = AESGCM(derived_key)

    pem = aesgcm.decrypt(nonce, encrypted_private_key, None)

    return pem



# ============================================================
# TEST CONFIGURATION
# ============================================================

password = b"MonMotDePasse123!"


# ============================================================
# TEST 1 - RSA KEY GENERATION AND SERIALIZATION
# ============================================================

print("\n" + "=" * 60)
print("TEST 1 - RSA KEY GENERATION AND SERIALIZATION")
print("=" * 60)

print("\n[1.1] Generating RSA key pair...")
cle_prive, cle_public = generate_rsa_keys()

print("\n[1.2] Exporting RSA keys to PEM format...")
pem_private = export_private_key(cle_prive)
pem_public = export_public_key(cle_public)

print("Private key exported successfully.")
print("Public key exported successfully.")

print("\n[1.3] Loading public key from PEM...")
cle_public = load_public_key(pem_public)

print("Public key type:", type(cle_public))
print("Private key serialized successfully (not yet protected).")


# ============================================================
# TEST 2 - RSA-OAEP ENCRYPTION AND DECRYPTION
# ============================================================

print("\n" + "=" * 60)
print("TEST 2 - RSA-OAEP AES KEY ENCRYPTION")
print("=" * 60)

print("\n[2.1] Generating a random AES-256 key...")
aes_key = os.urandom(32)

print("Original AES key generated (32 bytes / 256 bits).")

print("\n[2.2] Encrypting AES key with RSA public key...")
encrypted_key = encrypt_aes_key(aes_key, cle_public)

print("AES key encrypted successfully.")
print("Encrypted key size:", len(encrypted_key), "bytes")

print("\n[2.3] Decrypting AES key with RSA private key...")
decrypted_key = decrypt_aes_key(encrypted_key, cle_prive)

print("AES key decrypted successfully.")

print("\n[2.4] Verifying key recovery...")
print("Original AES key :", aes_key.hex())
print("Recovered AES key:", decrypted_key.hex())
print("Keys identical:", aes_key == decrypted_key)

print("\n[2.5] Testing OAEP randomness...")
encrypted_key2 = encrypt_aes_key(aes_key, cle_public)

print("Encrypting the same AES key a second time...")
print("Ciphertexts different:", encrypted_key != encrypted_key2)


# ============================================================
# TEST 3 - SCRYPT PASSWORD-BASED KEY DERIVATION
# ============================================================

print("\n" + "=" * 60)
print("TEST 3 - SCRYPT KEY DERIVATION")
print("=" * 60)

print("\n[3.1] Generating a random salt...")
salt = os.urandom(16)

print("Salt generated (16 bytes).")

print("\n[3.2] Deriving AES key using Scrypt...")
key = derive_key(password, salt)

print("Derived key length:", len(key), "bytes")
print("Expected length: 32 bytes (256 bits)")
print("Correct key length:", len(key) == 32)


# ============================================================
# TEST 4 - PRIVATE KEY PROTECTION WITH SCRYPT + AES-GCM
# ============================================================

print("\n" + "=" * 60)
print("TEST 4 - PRIVATE KEY PROTECTION AND RECOVERY")
print("=" * 60)

print("\n[4.1] Protecting RSA private key...")

blob = protect_private_key(pem_private, password)

salt_protected, nonce_protected, encrypted_private_key = blob

print("Private key encrypted successfully.")
print("Stored salt size:", len(salt_protected), "bytes")
print("Stored nonce size:", len(nonce_protected), "bytes")
print("Encrypted private key size:", len(encrypted_private_key), "bytes")

print("\n[4.2] Recovering private key PEM...")

restored_pem = unprotect_private_key(blob, password)

print("Private key PEM recovered successfully.")

print("\n[4.3] Loading recovered RSA private key...")

restored_private_key = load_private_key(restored_pem)

print("Recovered private key type:", type(restored_private_key))

print("\n[4.4] Comparing original and recovered keys...")

print("PEM contents identical:", pem_private == restored_pem)

keys_identical = (
    cle_prive.private_numbers()
    == restored_private_key.private_numbers()
)

print("RSA private keys identical:", keys_identical)


# ============================================================
# TEST 5 - WRONG PASSWORD REJECTION
# ============================================================

print("\n" + "=" * 60)
print("TEST 5 - WRONG PASSWORD REJECTION")
print("=" * 60)

print("\n[5.1] Trying to recover private key with wrong password...")

wrong_password_rejected = False

try:
    unprotect_private_key(blob, b"WrongPassword123!")

    print("FAILED: Wrong password was accepted.")

except Exception as e:
    from cryptography.exceptions import InvalidTag

    if isinstance(e, InvalidTag):
        wrong_password_rejected = True
        print("SUCCESS: Wrong password rejected.")
        print("Exception:", type(e).__name__)
    else:
        raise


# ============================================================
# FINAL RESULTS
# ============================================================

print("\n" + "=" * 60)
print("FINAL TEST RESULTS")
print("=" * 60)

results = {
    "RSA key generation": True,
    "RSA public key loading": isinstance(
        cle_public, rsa.RSAPublicKey
    ),
    "RSA-OAEP encryption/decryption": aes_key == decrypted_key,
    "OAEP randomness": encrypted_key != encrypted_key2,
    "Scrypt key derivation": len(key) == 32,
    "Private key protection": pem_private == restored_pem,
    "Private key recovery": keys_identical,
    "Wrong password rejection": wrong_password_rejected
}

for test_name, success in results.items():
    status = "SUCCESS" if success else "FAILED"
    print(f"{test_name}: {status}")

print("=" * 60)

if all(results.values()):
    print("ALL TESTS PASSED!")
else:
    print("SOME TESTS FAILED!")
    
print("=" * 60)



#gggggggggggggggggggggggggggggg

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

try:
    decrypt_aes_key(
        encrypted_aes_key_for_charlie,
        bob_private_key
    )
    print("FAILED : Bob a pu récupérer la clé de Charlie.")

except ValueError:
    print("SUCCESS : Bob ne peut pas récupérer la clé destinée à Charlie.")

print("\n========== FIN DES TESTS ==========")
