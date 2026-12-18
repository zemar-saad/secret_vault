
import customtkinter as ctk
from tkinter import filedialog, messagebox
from pathlib import Path
import sys

from secure_vault.users import  register_user, get_user_keys, unlock_user_private_keys
from secure_vault.vault import add_file, read_file, list_accessible_files
from secure_vault.audit.integrity import generate_hmac_key

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

ctk.set_appearance_mode("light")
ctk.set_default_color_theme("blue")

from secure_vault.config import AUDIT_DIR, LOG_PATH, HMAC_KEY_PATH

# IMPORTANT : stockage temporaire pour la démonstration locale.
# La persistance sécurisée et la distribution de cette clé
# entre utilisateurs devront être finalisées avant production.


def get_hmac_key():
    AUDIT_DIR.mkdir(parents=True, exist_ok=True)

    if HMAC_KEY_PATH.exists():
        return HMAC_KEY_PATH.read_bytes()

    key = generate_hmac_key()
    HMAC_KEY_PATH.write_bytes(key)
    return key


# --------------------------------------------------
# APPLICATION
# --------------------------------------------------

class SecureVaultApp(ctk.CTk):

    def __init__(self):
        super().__init__()

        self.title("Secure Vault")
        self.geometry("1100x700")
        self.minsize(900, 600)

        self.user_id = None
        self.password = None
        self.hmac_key = None

        self.configure(fg_color="#F8FAFC")

        self.show_login()

    # --------------------------------------------------
    # UTILITAIRES UI
    # --------------------------------------------------

    def clear_window(self):
        for widget in self.winfo_children():
            widget.destroy()

    def create_button(self, parent, text, command, primary=True):
        return ctk.CTkButton(
            parent,
            text=text,
            command=command,
            height=40,
            corner_radius=8,
            fg_color="#18181B" if primary else "#FFFFFF",
            hover_color="#27272A" if primary else "#F1F5F9",
            text_color="#FFFFFF" if primary else "#18181B",
            border_width=0 if primary else 1,
            border_color="#E2E8F0"
        )

    # --------------------------------------------------
    # LOGIN
    # --------------------------------------------------

    def show_login(self):
        self.clear_window()

        container = ctk.CTkFrame(
            self,
            fg_color="#FFFFFF",
            corner_radius=16,
            border_width=1,
            border_color="#E2E8F0",
            width=400,
            height=480
        )
        container.place(relx=0.5, rely=0.5, anchor="center")
        container.pack_propagate(False)

        ctk.CTkLabel(
            container,
            text="SECURE VAULT",
            font=("Segoe UI", 26, "bold"),
            text_color="#18181B"
        ).pack(pady=(45, 8))

        ctk.CTkLabel(
            container,
            text="Secure file sharing platform",
            text_color="#71717A",
            font=("Segoe UI", 13)
        ).pack(pady=(0, 35))

        self.login_id = ctk.CTkEntry(
            container,
            placeholder_text="Identifiant",
            width=300,
            height=42
        )
        self.login_id.pack(pady=8)

        self.login_password = ctk.CTkEntry(
            container,
            placeholder_text="Mot de passe",
            show="*",
            width=300,
            height=42
        )
        self.login_password.pack(pady=8)

        self.create_button(
            container,
            "Se connecter",
            self.login
        ).pack(pady=(22, 10))

        self.create_button(
            container,
            "Créer un compte",
            self.show_register,
            primary=False
        ).pack()

    def login(self):
        user_id = self.login_id.get().strip()
        password = self.login_password.get().encode("utf-8")

        if not user_id or not password:
            messagebox.showwarning(
                "Champs manquants",
                "Veuillez remplir tous les champs."
            )
            return

        try:
            keys = get_user_keys(user_id)

            unlock_user_private_keys(
                keys[2],
                keys[3],
                password
            )

            self.user_id = user_id
            self.password = password
            self.hmac_key = get_hmac_key()

            self.show_dashboard()

        except Exception:
            messagebox.showerror(
                "Connexion refusée",
                "Identifiant ou mot de passe incorrect."
            )

    # --------------------------------------------------
    # REGISTER
    # --------------------------------------------------

    def show_register(self):
        self.clear_window()

        container = ctk.CTkFrame(
            self,
            fg_color="#FFFFFF",
            corner_radius=16,
            border_width=1,
            border_color="#E2E8F0",
            width=400,
            height=500
        )
        container.place(relx=0.5, rely=0.5, anchor="center")
        container.pack_propagate(False)

        ctk.CTkLabel(
            container,
            text="Créer un compte",
            font=("Segoe UI", 24, "bold"),
            text_color="#18181B"
        ).pack(pady=(40, 25))

        self.register_id = ctk.CTkEntry(
            container,
            placeholder_text="Identifiant",
            width=300,
            height=42
        )
        self.register_id.pack(pady=8)

        self.register_password = ctk.CTkEntry(
            container,
            placeholder_text="Mot de passe",
            show="*",
            width=300,
            height=42
        )
        self.register_password.pack(pady=8)

        self.create_button(
            container,
            "Créer mon compte",
            self.register
        ).pack(pady=20)

        self.create_button(
            container,
            "Retour",
            self.show_login,
            primary=False
        ).pack()

    def register(self):
        user_id = self.register_id.get().strip()
        password = self.register_password.get().encode("utf-8")

        if not user_id or not password:
            messagebox.showwarning(
                "Champs manquants",
                "Veuillez remplir tous les champs."
            )
            return

        try:
            register_user(user_id, password)

            messagebox.showinfo(
                "Succès",
                "Compte créé avec succès."
            )

            self.show_login()

        except Exception as error:
            messagebox.showerror(
                "Erreur",
                str(error)
            )

    # --------------------------------------------------
    # DASHBOARD
    # --------------------------------------------------

    def show_dashboard(self):
        self.clear_window()

        sidebar = ctk.CTkFrame(
            self,
            width=220,
            corner_radius=0,
            fg_color="#18181B"
        )
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        ctk.CTkLabel(
            sidebar,
            text="SECURE VAULT",
            font=("Segoe UI", 21, "bold"),
            text_color="#FFFFFF"
        ).pack(pady=(35, 8))

        ctk.CTkLabel(
            sidebar,
            text="FILE MANAGEMENT",
            font=("Segoe UI", 10),
            text_color="#A1A1AA"
        ).pack(pady=(0, 35))

        self.sidebar_button(
            sidebar, "Overview", self.show_dashboard
        )

        self.sidebar_button(
            sidebar, "Mes fichiers", self.show_files
        )

        self.sidebar_button(
            sidebar, "Ajouter un fichier", self.add_file_ui
        )

        self.sidebar_button(
            sidebar, "Déconnexion", self.logout
        )

        main = ctk.CTkFrame(
            self,
            fg_color="#F8FAFC",
            corner_radius=0
        )
        main.pack(side="right", fill="both", expand=True)

        ctk.CTkLabel(
            main,
            text="Dashboard",
            font=("Segoe UI", 28, "bold"),
            text_color="#18181B"
        ).pack(anchor="w", padx=40, pady=(40, 5))

        ctk.CTkLabel(
            main,
            text=f"Bienvenue, {self.user_id}",
            font=("Segoe UI", 14),
            text_color="#71717A"
        ).pack(anchor="w", padx=40)

        card = ctk.CTkFrame(
            main,
            fg_color="#FFFFFF",
            corner_radius=12,
            border_width=1,
            border_color="#E2E8F0"
        )
        card.pack(fill="x", padx=40, pady=35)

        files = list_accessible_files(self.user_id)

        ctk.CTkLabel(
            card,
            text="Fichiers accessibles",
            font=("Segoe UI", 14),
            text_color="#71717A"
        ).pack(anchor="w", padx=25, pady=(22, 5))

        ctk.CTkLabel(
            card,
            text=str(len(files)),
            font=("Segoe UI", 36, "bold"),
            text_color="#18181B"
        ).pack(anchor="w", padx=25, pady=(0, 22))

        self.create_button(
            main,
            " +  Ajouter un fichier",
            self.add_file_ui
        ).pack(anchor="w", padx=40)

    def sidebar_button(self, parent, text, command):
        button = ctk.CTkButton(
            parent,
            text=text,
            command=command,
            anchor="w",
            height=42,
            corner_radius=7,
            fg_color="transparent",
            hover_color="#27272A",
            text_color="#E4E4E7"
        )
        button.pack(fill="x", padx=15, pady=4)

    # --------------------------------------------------
    # ADD FILE
    # --------------------------------------------------

    def add_file_ui(self):
        file_path = filedialog.askopenfilename(
            title="Sélectionner un fichier"
        )

        if not file_path:
            return

        members_window = ctk.CTkInputDialog(
            text="Identifiants des membres (séparés par des virgules)",
            title="Partager le fichier"
        )

        members_text = members_window.get_input()

        if members_text is None:
            return

        members = [
            member.strip()
            for member in members_text.split(",")
            if member.strip()
        ]

        try:
            file_id = add_file(
                file_path=file_path,
                members=members,
                user_id=self.user_id,
                password=self.password,
                hmac_key=self.hmac_key,
                log_path=LOG_PATH
            )

            messagebox.showinfo(
                "Fichier ajouté",
                f"Fichier chiffré et stocké avec succès.\n\nID : {file_id}"
            )

            self.show_dashboard()

        except Exception as error:
            messagebox.showerror(
                "Erreur",
                str(error)
            )

    # --------------------------------------------------
    # FILE LIST
    # --------------------------------------------------

    def show_files(self):
        self.clear_window()

        frame = ctk.CTkFrame(
            self,
            fg_color="#F8FAFC",
            corner_radius=0
        )
        frame.pack(fill="both", expand=True)

        ctk.CTkLabel(
            frame,
            text="Mes fichiers",
            font=("Segoe UI", 28, "bold"),
            text_color="#18181B"
        ).pack(anchor="w", padx=35, pady=30)

        files = list_accessible_files(self.user_id)

        if not files:
            ctk.CTkLabel(
                frame,
                text="Aucun fichier accessible.",
                text_color="#71717A"
            ).pack(pady=30)
        else:
            for item in files:
                self.file_card(frame, item)

        self.create_button(
            frame,
            "Retour au dashboard",
            self.show_dashboard,
            primary=False
        ).pack(anchor="w", padx=35, pady=20)

    def file_card(self, parent, item):
        card = ctk.CTkFrame(
            parent,
            fg_color="#FFFFFF",
            corner_radius=10,
            border_width=1,
            border_color="#E2E8F0"
        )
        card.pack(fill="x", padx=35, pady=7)

        info = ctk.CTkFrame(card, fg_color="transparent")
        info.pack(side="left", padx=20, pady=15, expand=True, fill="x")

        ctk.CTkLabel(
            info,
            text=item["filename"],
            font=("Segoe UI", 14, "bold"),
            text_color="#18181B"
        ).pack(anchor="w")

        ctk.CTkLabel(
            info,
            text=f"Propriétaire : {item['owner']}",
            text_color="#71717A"
        ).pack(anchor="w")

        self.create_button(
            card,
            "Télécharger",
            lambda: self.download_file(item),
            primary=False
        ).pack(side="right", padx=15)

    # --------------------------------------------------
    # DOWNLOAD FILE
    # --------------------------------------------------

    def download_file(self, item):
        destination = filedialog.asksaveasfilename(
            title="Enregistrer le fichier",
            initialfile=item["filename"]
        )

        if not destination:
            return

        try:
            read_file(
                user_id=self.user_id,
                password=self.password,
                file_id=item["file_id"],
                destination_path=destination,
                hmac_key=self.hmac_key,
                log_path=LOG_PATH
            )

            messagebox.showinfo(
                "Téléchargement terminé",
                "Fichier déchiffré et enregistré avec succès."
            )

        except Exception as error:
            messagebox.showerror(
                "Erreur",
                str(error)
            )

    # --------------------------------------------------
    # LOGOUT
    # --------------------------------------------------

    def logout(self):
        self.user_id = None
        self.password = None
        self.hmac_key = None
        self.show_login()


# --------------------------------------------------
# START
# --------------------------------------------------

if __name__ == "__main__":
    app = SecureVaultApp()
    app.mainloop()
