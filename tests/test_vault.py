
import os
import tempfile
from pathlib import Path

from secure_vault.users import register_user
from secure_vault.vault import add_file, read_file, list_accessible_files


print("\n========== TESTS : VAULT ==========\n")

with tempfile.TemporaryDirectory() as temp_dir:

    temp_dir = Path(temp_dir)

    # Préparation
    alice_password = b"AlicePassword123!"
    bob_password = b"BobPassword123!"
    charlie_password = b"CharliePassword123!"

    register_user("alice", alice_password)
    register_user("bob", bob_password)
    register_user("charlie", charlie_password)

    hmac_key = os.urandom(32)
    log_path = temp_dir / "audit.json"

    source_file = Path(r"D:\ece\side-projects\secure-vault\rapport.pdf")
    print("Fichier source existe :", source_file.exists())

    # TEST 1 : Ajout d'un fichier
    file_id = add_file(
        source_file,
        ["bob", "charlie"],
        "alice",
        alice_password,
        hmac_key,
        log_path
    )

    print("[TEST 1] Ajout du fichier :", "SUCCESS" if file_id else "FAILED")

    # TEST 2 : Bob récupère le fichier
    bob_output = temp_dir / "bob" / "rapport.txt"

    result = read_file(
        "bob",
        bob_password,
        file_id,
        bob_output,
        hmac_key,
        log_path
    )

    print(
        "[TEST 2] Lecture par Bob :",
        "SUCCESS" if bob_output.read_bytes() == source_file.read_bytes() else "FAILED"
    )

    # TEST 3 : Charlie récupère le fichier
    charlie_output = temp_dir / "charlie" / "rapport.txt"

    read_file(
        "charlie",
        charlie_password,
        file_id,
        charlie_output,
        hmac_key,
        log_path
    )

    print(
        "[TEST 3] Lecture par Charlie :",
        "SUCCESS" if charlie_output.read_bytes() == source_file.read_bytes() else "FAILED"
    )

    # TEST 4 : Liste des fichiers accessibles
    alice_files = list_accessible_files("alice")
    bob_files = list_accessible_files("bob")

    print(
        "[TEST 4] Liste des fichiers :",
        "SUCCESS" if any(f["file_id"] == file_id for f in alice_files)
        and any(f["file_id"] == file_id for f in bob_files)
        else "FAILED"
    )

print("\n========== FIN DES TESTS POSETIFS ==========\n")



print("\n========== TESTS NÉGATIFS : VAULT ==========")

eve_password = b"EvePassword123!"
register_user("eve_test", eve_password)

try:
    read_file(
        user_id="eve_test",
        password=eve_password,
        file_id="7e014ed0552c40e2bd72cfdf29315ed9",
        destination_path="vault_data/unauthorized.pdf",
        hmac_key=hmac_key,
        log_path=log_path
    )
    print("[TEST 1] Accès non autorisé : FAILED")

except PermissionError:
    print("[TEST 1] Accès non autorisé : SUCCESS")