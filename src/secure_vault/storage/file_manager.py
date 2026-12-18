
import json
import shutil
import re
from pathlib import Path

#BASE_FILES_DIR = Path( r"D:\ece\side-projects\secure-vault\vault_data\files")
from ..config import BASE_FILES_DIR

def validate_file_id(file_id):
    if not isinstance(file_id, str) or not re.fullmatch(
        r"[a-zA-Z0-9_-]{3,32}", file_id
    ):
        raise ValueError("Identifiant de fichier invalide.")


def get_file_directory(file_id):
    validate_file_id(file_id)

    base_dir = BASE_FILES_DIR.resolve()
    directory = (base_dir / file_id).resolve()

    if directory.parent != base_dir:
        raise ValueError("Tentative de Path Traversal détectée.")

    return directory


def store_encrypted_file(file_id, encrypted_content, metadata):
    if not isinstance(encrypted_content, bytes):
        raise TypeError("Le contenu doit être en bytes.")

    if not isinstance(metadata, dict):
        raise TypeError("Les métadonnées doivent être un dictionnaire.")

    directory = get_file_directory(file_id)
    directory.mkdir(parents=True, exist_ok=False)

    try:
        with open(directory / "metadata.json", "w", encoding="utf-8") as file:
            json.dump(metadata, file, indent=4)

        (directory / "encrypted_content.bin").write_bytes(encrypted_content)

    except Exception:
        shutil.rmtree(directory)
        raise


def get_file(file_id):
    directory = get_file_directory(file_id)

    if not directory.is_dir():
        raise FileNotFoundError(f"Fichier {file_id} introuvable.")

    with open(directory / "metadata.json", "r", encoding="utf-8") as file:
        stored_metadata = json.load(file)

    stored_encrypted_content = (
        directory / "encrypted_content.bin"
    ).read_bytes()

    return file_id, stored_metadata, stored_encrypted_content


def list_files():
    if not BASE_FILES_DIR.is_dir():
        return []

    return [
        subdir.name
        for subdir in BASE_FILES_DIR.iterdir()
        if subdir.is_dir()
    ]


def delete_file(file_id):
    directory = get_file_directory(file_id)

    if not directory.is_dir():
        raise FileNotFoundError(f"Fichier {file_id} introuvable.")

    shutil.rmtree(directory)


# tests

if __name__ == "__main__":

    print("\n========== TESTS : FILE MANAGER ==========")

    # TEST 1 : Validation des identifiants
    print("\n[TEST 1] Validation des identifiants")

    validate_file_id("file_001")
    print("Identifiant valide : SUCCESS")

    try:
        validate_file_id("../users/bob")
        print("Path Traversal rejeté : FAILED")
    except ValueError:
        print("Path Traversal rejeté : SUCCESS")

    try:
        validate_file_id(123)
        print("Type invalide rejeté : FAILED")
    except ValueError:
        print("Type invalide rejeté : SUCCESS")

    # TEST 2 : Stockage
    print("\n[TEST 2] Stockage d'un fichier")

    file_id = "file_004"
    encrypted_content = b"\x8a\x3f\x12\xab\x44\x90"

    metadata = {
        "file_id": file_id,
        "filename": "rapport.pdf",
        "owner": "salim",
        "members": ["salim"]
    }

    store_encrypted_file(file_id, encrypted_content, metadata)

    directory = get_file_directory(file_id)

    print("Dossier créé :", directory.is_dir())
    print("Metadata créée :", (directory / "metadata.json").is_file())
    print("Contenu binaire créé :", (directory / "encrypted_content.bin").is_file())

    # TEST 3 : Rejet des doublons
    print("\n[TEST 3] Protection contre les doublons")

    try:
        store_encrypted_file(file_id, encrypted_content, metadata)
        print("Rejet du doublon : FAILED")
    except FileExistsError:
        print("Rejet du doublon : SUCCESS")

    # TEST 4 : Validation des types
    print("\n[TEST 4] Validation des types")

    try:
        store_encrypted_file("test_file_002", "not bytes", metadata)
        print("Rejet du contenu invalide : FAILED")
    except TypeError:
        print("Rejet du contenu invalide : SUCCESS")

    try:
        store_encrypted_file("test_file_003", encrypted_content, [])
        print("Rejet des métadonnées invalides : FAILED")
    except TypeError:
        print("Rejet des métadonnées invalides : SUCCESS")

    # TEST 5 : Récupération
    print("\n[TEST 5] Récupération d'un fichier")

    stored_file_id, stored_metadata, stored_content = get_file(file_id)

    print("ID identique :", stored_file_id == file_id)
    print("Metadata identiques :", stored_metadata == metadata)
    print("Contenu identique :", stored_content == encrypted_content)

    try:
        get_file("file_inexistant")
        print("Fichier inexistant rejeté : FAILED")
    except FileNotFoundError:
        print("Fichier inexistant rejeté : SUCCESS")

    # TEST 6 : Liste des fichiers
    print("\n[TEST 6] Liste des fichiers")

    files = list_files()

    print("Fichier présent dans la liste :", file_id in files)

    # TEST 7 : Suppression
    print("\n[TEST 7] Suppression d'un fichier")

    delete_file(file_id)

    print("Dossier supprimé :", not directory.exists())
    print("ID absent de la liste :", file_id not in list_files())

    try:
        delete_file(file_id)
        print("Suppression d'un inexistant : FAILED")
    except FileNotFoundError:
        print("Suppression d'un inexistant : SUCCESS")

    # TEST 8 : Path Traversal
    print("\n[TEST 8] Protection Path Traversal")

    for function_name, function in [
        ("get_file", get_file),
        ("delete_file", delete_file),
        ("store_encrypted_file", store_encrypted_file)
    ]:
        try:
            if function_name == "store_encrypted_file":
                function("../users/bob", encrypted_content, metadata)
            else:
                function("../users/bob")

            print(f"{function_name} : FAILED")
        except ValueError:
            print(f"{function_name} : SUCCESS")

    print("\n========== FIN DES TESTS ==========")
