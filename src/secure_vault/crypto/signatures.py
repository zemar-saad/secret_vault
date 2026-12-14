import json 
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
import os
from .key_management import generate_rsa_keys
from cryptography.exceptions import InvalidSignature

def serialize_metadata(metadata):
    serialized = json.dumps(
        metadata,
        sort_keys=True
    ).encode("utf-8")

    return serialized


def sign_metadata(metadata, private_key) : 
    serialized = serialize_metadata(metadata)

    signature = private_key.sign(
        serialized,
        padding.PSS(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
            ),
            algorithm=hashes.SHA256()
        )
    
    return signature



def verify_signature(metadata,signature,public_key):
    serialized = serialize_metadata(metadata)

    try :
        public_key.verify(
            signature,
            serialized,
            padding.PSS(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
                ),
                algorithm=hashes.SHA256()
            )
        return True
    except InvalidSignature :
        return False
   


# test 
private_key1, public_key1 = generate_rsa_keys()
private_key2, public_key2 = generate_rsa_keys()

metadata1 = {
    "filename": "rapport.pdf",
    "owner": "alice"
}

metadata2 = {
    "owner": "alice",
    "filename": "rapport.pdf"
}

metadata3 = {
    "owner": "alice",
    "filename": "clix.pdf"
}


print("\n========== TESTS : SIGNATURES RSA-PSS ==========")

# Test 1 : sérialisation déterministe
result = serialize_metadata(metadata1) == serialize_metadata(metadata2)
print(f"Sérialisation déterministe : {'SUCCESS' if result else 'FAILED'}")

# Test 2 : aléa RSA-PSS
signature1 = sign_metadata(metadata1, private_key1)
signature2 = sign_metadata(metadata2, private_key1)

result = signature1 != signature2
print(f"Randomisation RSA-PSS : {'SUCCESS' if result else 'FAILED'}")

# Test 3 : vérification avec la bonne clé
result = verify_signature(metadata1, signature1, public_key1)
print(f"Signature valide : {'SUCCESS' if result else 'FAILED'}")

# Test 4 : métadonnées modifiées
result = not verify_signature(metadata3, signature1, public_key1)
print(f"Détection de modification : {'SUCCESS' if result else 'FAILED'}")

# Test 5 : mauvaise clé publique
result = not verify_signature(metadata1, signature1, public_key2)
print(f"Rejet de la mauvaise clé : {'SUCCESS' if result else 'FAILED'}")

print("\n========== FIN DES TESTS ==========")