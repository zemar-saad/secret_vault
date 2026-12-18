
from secure_vault.users import register_user
from secure_vault.vault import (
    add_file,
    read_file,
    list_accessible_files,
)

from secure_vault import users
from secure_vault.storage import file_manager
from secure_vault.crypto import encryption


def test_vault_file_sharing(tmp_path, monkeypatch):
    # Isolation du stockage : aucune modification du vrai coffre
    users_dir = tmp_path / "users"
    files_dir = tmp_path / "files"

    monkeypatch.setattr(users, "BASE_USERS_DIR", users_dir)
    monkeypatch.setattr(file_manager, "BASE_FILES_DIR", files_dir)
    monkeypatch.setattr(encryption, "BASE_FILES_DIR", files_dir)

    # Création des utilisateurs
    alice_password = b"AlicePassword123!"
    bob_password = b"BobPassword123!"
    charlie_password = b"CharliePassword123!"
    eve_password = b"EvePassword123!"

    register_user("alice", alice_password)
    register_user("bob", bob_password)
    register_user("charlie", charlie_password)
    register_user("eve_test", eve_password)

    # Création d'un fichier source temporaire
    source_file = tmp_path / "rapport.pdf"
    source_content = b"Contenu de test du fichier PDF."
    source_file.write_bytes(source_content)

    hmac_key = b"A" * 32
    log_path = tmp_path / "audit.json"

    # Alice ajoute le fichier et le partage avec Bob et Charlie
    file_id = add_file(
        source_file,
        ["bob", "charlie"],
        "alice",
        alice_password,
        hmac_key,
        log_path,
    )

    assert file_id

    # Bob récupère le fichier
    bob_output = tmp_path / "bob" / "rapport.pdf"

    read_file(
        "bob",
        bob_password,
        file_id,
        bob_output,
        hmac_key,
        log_path,
    )

    assert bob_output.read_bytes() == source_content

    # Charlie récupère le fichier
    charlie_output = tmp_path / "charlie" / "rapport.pdf"

    read_file(
        "charlie",
        charlie_password,
        file_id,
        charlie_output,
        hmac_key,
        log_path,
    )

    assert charlie_output.read_bytes() == source_content

    # Vérification de la liste des fichiers accessibles
    alice_files = list_accessible_files("alice")
    bob_files = list_accessible_files("bob")

    assert any(f["file_id"] == file_id for f in alice_files)
    assert any(f["file_id"] == file_id for f in bob_files)

    # Eve n'est pas membre : accès refusé
    try:
        read_file(
            "eve_test",
            eve_password,
            file_id,
            tmp_path / "eve" / "rapport.pdf",
            hmac_key,
            log_path,
        )
    except PermissionError:
        pass
    else:
        raise AssertionError(
            "Eve aurait dû être empêchée de lire le fichier."
        )
