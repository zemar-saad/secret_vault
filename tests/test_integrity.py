
import os
import json
import tempfile

from pathlib import Path
from secure_vault.audit.integrity import (
    generate_hmac_key,
    log_operation,
    verify_log,
    wrap_hmac_key_for_members,
    unwrap_hmac_key_for_member
)
from secure_vault.crypto.key_management import generate_rsa_keys


print("\n========== PHASE 6 : TESTS HMAC ==========\n")

success = 0
total = 8

with tempfile.TemporaryDirectory() as temp_dir:

    log_path = Path(temp_dir) / "audit_log.json"

    hmac_key = generate_hmac_key()

    # TEST 1 : Generation de la cle HMAC
    print("[TEST 1] Generation de la cle HMAC")

    if isinstance(hmac_key, bytes) and len(hmac_key) == 32:
        print("SUCCESS : Cle HMAC de 256 bits generee.")
        success += 1
    else:
        print("FAILED : Taille incorrecte.")

    print()

    # Creation de trois operations
    log_operation(log_path, hmac_key, "alice", "USER_REGISTERED")
    log_operation(log_path, hmac_key, "alice", "FILE_UPLOADED", "file_001")
    log_operation(log_path, hmac_key, "bob", "FILE_DOWNLOADED", "file_001")

    original_entries = json.loads(log_path.read_text(encoding="utf-8"))

    # TEST 2 : Verification du journal intact
    print("[TEST 2] Verification du journal intact")

    if verify_log(log_path, hmac_key):
        print("SUCCESS : Journal authentique.")
        success += 1
    else:
        print("FAILED : Journal invalide.")

    print()

    # TEST 3 : Modification d'une entree
    print("[TEST 3] Detection d'une modification")

    tampered_entries = json.loads(json.dumps(original_entries))
    tampered_entries[0]["action"] = "FILE_DELETED"

    tampered_path = Path(temp_dir) / "tampered.json"
    tampered_path.write_text(json.dumps(tampered_entries), encoding="utf-8")

    if not verify_log(tampered_path, hmac_key):
        print("SUCCESS : Modification detectee.")
        success += 1
    else:
        print("FAILED : Modification non detectee.")

    print()

    # TEST 4 : Suppression d'une entree
    print("[TEST 4] Detection d'une suppression")

    deleted_entries = original_entries[1:]

    deleted_path = Path(temp_dir) / "deleted.json"
    deleted_path.write_text(json.dumps(deleted_entries), encoding="utf-8")

    if not verify_log(deleted_path, hmac_key):
        print("SUCCESS : Suppression detectee.")
        success += 1
    else:
        print("FAILED : Suppression non detectee.")

    print()

    # TEST 5 : Reorganisation des entrees
    print("[TEST 5] Detection d'une reorganisation")

    reordered_entries = list(reversed(original_entries))

    reordered_path = Path(temp_dir) / "reordered.json"
    reordered_path.write_text(json.dumps(reordered_entries), encoding="utf-8")

    if not verify_log(reordered_path, hmac_key):
        print("SUCCESS : Reorganisation detectee.")
        success += 1
    else:
        print("FAILED : Reorganisation non detectee.")

    print()

    # TEST 6 : Mauvaise cle HMAC
    print("[TEST 6] Rejet d'une mauvaise cle")

    wrong_key = os.urandom(32)

    if not verify_log(log_path, wrong_key):
        print("SUCCESS : Mauvaise cle rejetee.")
        success += 1
    else:
        print("FAILED : Mauvaise cle acceptee.")

    print()

    # TEST 7 : Distribution de la cle HMAC
    print("[TEST 7] Distribution RSA-OAEP")

    alice_private, alice_public = generate_rsa_keys()
    bob_private, bob_public = generate_rsa_keys()

    encrypted_keys = wrap_hmac_key_for_members(
        hmac_key,
        {
            "alice": alice_public,
            "bob": bob_public
        }
    )

    alice_key = unwrap_hmac_key_for_member(
        encrypted_keys, "alice", alice_private
    )

    bob_key = unwrap_hmac_key_for_member(
        encrypted_keys, "bob", bob_private
    )

    if alice_key == hmac_key and bob_key == hmac_key:
        print("SUCCESS : Alice et Bob recuperent la cle HMAC.")
        success += 1
    else:
        print("FAILED : Recuperation incorrecte.")

    print()

    # TEST 8 : Refus d'ajouter une entree a un journal modifie
    print("[TEST 8] Protection contre l'ajout sur journal compromis")

    try:
        log_operation(
            tampered_path,
            hmac_key,
            "alice",
            "FILE_UPLOADED",
            "file_002"
        )
        print("FAILED : Ajout accepte sur journal compromis.")
    except ValueError:
        print("SUCCESS : Ajout refuse.")

        success += 1

print("\n========== RESULTATS ==========")
print(f"Tests reussis : {success}/{total}")

if success == total:
    print("ALL TESTS PASSED!")
else:
    print("SOME TESTS FAILED!")
