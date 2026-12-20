"""Sealbox desktop main window."""

from __future__ import annotations

import json
import os
from pathlib import Path

from PySide6.QtCore import QTimer, QSettings, QByteArray, Qt
from PySide6.QtGui import QAction, QKeySequence, QClipboard
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QHBoxLayout, QVBoxLayout, QListWidget,
    QListWidgetItem, QTextEdit, QPushButton, QStatusBar, QLabel, QMenu,
    QFileDialog, QMessageBox, QInputDialog,
)

from .. import armor
from .. import crypto
from .. import file_modes
from .. import message_modes
from .. import keys
from ..i18n import STRINGS
from .dialogs import FirstRunDialog, FingerprintDialog, PasswordDialog
from .worker import CryptoWorker


class MainWindow(QMainWindow):
    def __init__(self, screenshot_mode: bool = False):
        super().__init__()
        self.setWindowTitle(STRINGS["app_name"])
        self.resize(900, 620)
        self.settings = QSettings("sealbox", "Sealbox")
        self.identity = None
        self.worker = None
        self._selected_contact = None
        self.clipboard_timer = QTimer(self)
        self.clipboard_timer.setSingleShot(True)
        self.clipboard_timer.timeout.connect(self._clear_clipboard)
        self.auto_clear = bool(self.settings.value("clipboard_auto_clear", True, type=bool))

        keyring_ready = True
        if not screenshot_mode:
            try:
                if keys.has_identity_vault():
                    master, ok = PasswordDialog.get_password(self, "Unlock Sealbox identity", "Master password:")
                    if not ok:
                        keyring_ready = False
                    else:
                        self.identity = keys.load_identity_vault(master)
                else:
                    # One-time, fail-safe migration from 1.1.0's legacy Keyring record.
                    legacy = keys.load_identity()
                    if legacy is not None:
                        master, ok = PasswordDialog.get_password(
                            self, "Protect existing identity", "Create master password:", confirm=True)
                        if not ok:
                            keyring_ready = False
                            QMessageBox.warning(self, "Sealbox", "Identity migration was cancelled. Your existing identity remains unchanged in GNOME Keyring.")
                        else:
                            keys.store_identity_vault(legacy, master, remove_legacy=True)
                            self.identity = legacy
                    else:
                        first = FirstRunDialog(self)
                        if first.exec() == FirstRunDialog.Accepted:
                            master, ok = PasswordDialog.get_password(
                                self, "Create Sealbox identity", "Create master password:", confirm=True)
                            if ok:
                                identity = crypto.generate_identity()
                                keys.store_identity_vault(identity, master, remove_legacy=True)
                                self.identity = identity
            except keys.KeyManagementError as exc:
                keyring_ready = False
                QMessageBox.critical(self, "Sealbox - identity unavailable", str(exc) + "\n\nYour saved identity has not been deliberately deleted or replaced.")

            # A cancelled unlock/migration must never be mistaken for first launch.

        root = QWidget(self)
        layout = QHBoxLayout(root)
        layout.setContentsMargins(8, 8, 8, 8)

        left = QVBoxLayout()
        left.addWidget(QLabel("Contacts", root))
        self.contacts = QListWidget(root)
        self.contacts.currentItemChanged.connect(self._contact_selected)
        left.addWidget(self.contacts)
        layout.addLayout(left, 1)

        center = QVBoxLayout()
        self.plaintext = QTextEdit(root)
        self.plaintext.setPlaceholderText(STRINGS["plain_hint"])
        center.addWidget(self.plaintext, 1)
        buttons = QHBoxLayout()
        self.encrypt_button = QPushButton(STRINGS["encrypt"])
        self.decrypt_button = QPushButton(STRINGS["decrypt"])
        self.copy_button = QPushButton(STRINGS["copy"])
        self.encrypt_button.clicked.connect(self.encrypt)
        self.decrypt_button.clicked.connect(self.decrypt)
        self.copy_button.clicked.connect(self.copy_armored)
        buttons.addWidget(self.encrypt_button)
        buttons.addWidget(self.decrypt_button)
        buttons.addWidget(self.copy_button)
        center.addLayout(buttons)
        self.armored = QTextEdit(root)
        self.armored.setPlaceholderText(STRINGS["armor_hint"])
        center.addWidget(self.armored, 1)
        layout.addLayout(center, 3)
        self.setCentralWidget(root)

        self.status = QStatusBar(self)
        self.setStatusBar(self.status)
        self.status.showMessage(STRINGS["status_ready"])

        self._build_menus()
        self._load_contacts()
        geometry = self.settings.value("geometry")
        if isinstance(geometry, QByteArray):
            self.restoreGeometry(geometry)

    def closeEvent(self, event):
        self.settings.setValue("geometry", self.saveGeometry())
        super().closeEvent(event)

    def _build_menus(self):
        file_menu = self.menuBar().addMenu("File")
        actions = (
            ("New identity", QKeySequence.New, self.new_identity),
            ("Export my public key", QKeySequence("Ctrl+E"), self.export_public),
            ("Export encrypted identity backup", QKeySequence("Ctrl+B"), self.export_backup),
            ("Import identity backup", QKeySequence("Ctrl+Shift+B"), self.import_backup),
            ("Change master password…", QKeySequence("Ctrl+Shift+P"), self.change_master_password),
            ("Import contact", QKeySequence("Ctrl+I"), self.import_contact),
            ("Export contact", QKeySequence("Ctrl+Shift+E"), self.export_contact),
            ("Remove contact", QKeySequence("Ctrl+R"), self.remove_contact),
            ("Quit", QKeySequence.Quit, self.close),
        )
        for name, shortcut, callback in actions:
            action = QAction(name, self)
            action.setShortcut(shortcut)
            action.triggered.connect(callback)
            file_menu.addAction(action)

        files_menu = self.menuBar().addMenu("Files")
        encrypt_file_action = QAction("Encrypt file…", self)
        encrypt_file_action.setShortcut(QKeySequence("Ctrl+Alt+E"))
        encrypt_file_action.triggered.connect(self.encrypt_file)
        files_menu.addAction(encrypt_file_action)
        decrypt_file_action = QAction("Decrypt file…", self)
        decrypt_file_action.setShortcut(QKeySequence("Ctrl+Shift+D"))
        decrypt_file_action.triggered.connect(self.decrypt_file)
        files_menu.addAction(decrypt_file_action)

        crypto_menu = self.menuBar().addMenu("Crypto")
        self_action = QAction("Encrypt to self", self)
        self_action.setShortcut(QKeySequence("Ctrl+Shift+S"))
        self_action.triggered.connect(self.encrypt_to_self)
        crypto_menu.addAction(self_action)
        fingerprint_action = QAction("Copy my fingerprint", self)
        fingerprint_action.setShortcut(QKeySequence("Ctrl+Shift+F"))
        fingerprint_action.triggered.connect(self.copy_fingerprint)
        crypto_menu.addAction(fingerprint_action)

        view_menu = self.menuBar().addMenu("View")
        dark = QAction("Dark mode", self)
        dark.setCheckable(True)
        dark.setChecked(bool(self.settings.value("dark_mode", False, type=bool)))
        dark.triggered.connect(self.toggle_dark)
        view_menu.addAction(dark)

        help_menu = self.menuBar().addMenu("Help")
        threat = QAction("Threat model", self)
        threat.triggered.connect(lambda: QMessageBox.information(self, "Threat model", "Signed public-key messages provide sender authenticity. Password-only and combined messages provide authenticated encryption but do not identify the sender. Sealbox does not protect a compromised endpoint, desktop environment, keyring, or private keys. Message metadata is not hidden."))
        help_menu.addAction(threat)
        about = QAction("About", self)
        about.triggered.connect(lambda: QMessageBox.information(self, "About Sealbox", "Sealbox 1.3.0 — offline encrypted messaging and authenticated file encryption for Linux."))
        help_menu.addAction(about)

    def _load_contacts(self):
        self.contacts.clear()
        try:
            for contact in keys.list_contacts():
                name = contact.get("name") or contact["identity_id"][:8]
                fingerprint = contact["fingerprint"]
                compact = " ".join(fingerprint.split()[:4])
                glyph = "🔒 " if contact.get("verified") else "⚠ "
                item = QListWidgetItem(glyph + name + "\n" + compact)
                item.setData(Qt.UserRole, contact)
                self.contacts.addItem(item)
        except keys.KeyManagementError as exc:
            self._failure(str(exc))

    def _contact_selected(self, current, previous=None):
        self._selected_contact = current.data(Qt.UserRole) if current else None
        if self._selected_contact:
            state = "verified" if self._selected_contact.get("verified") else "unverified"
            self.status.showMessage(f"Active recipient: {self._selected_contact.get('name', 'Contact')} — {state}")

    def _require_identity(self) -> bool:
        if self.identity is None:
            self._failure(STRINGS["unavailable_keyring"])
            return False
        return True

    def _start_worker(self, operation, success, busy_status):
        if self.worker is not None and self.worker.isRunning():
            return
        self.encrypt_button.setEnabled(False)
        self.decrypt_button.setEnabled(False)
        self.status.showMessage(busy_status)
        self.worker = CryptoWorker(operation, self)
        self.worker.succeeded.connect(success)
        self.worker.failed.connect(self._worker_failed)
        self.worker.finished.connect(self._worker_finished)
        self.worker.start()

    def _worker_finished(self):
        self.encrypt_button.setEnabled(True)
        self.decrypt_button.setEnabled(True)

    def _worker_failed(self, message):
        self._failure(message)

    def _failure(self, message):
        readable = str(message).splitlines()[0] if str(message).strip() else "The operation failed"
        if len(readable) > 300:
            readable = readable[:297] + "…"
        QMessageBox.critical(self, "Sealbox", readable)
        self.status.showMessage("Operation failed")

    def encrypt(self):
        if not self._require_identity():
            return
        modes = ["Public key (signed)", "Password only", "Password + public key"]
        selected, ok = QInputDialog.getItem(self, "Encrypt message", "Encryption mode:", modes, 0, False)
        if not ok:
            return
        plaintext = self.plaintext.toPlainText()

        if selected == "Public key (signed)":
            if not self._selected_contact:
                QMessageBox.information(self, "Sealbox", STRINGS["no_recipient"])
                return
            if not self._selected_contact.get("verified"):
                answer = QMessageBox.question(self, "Sealbox", STRINGS["unverified_recipient"])
                if answer != QMessageBox.Yes:
                    return
            recipient = bytes(self._selected_contact["box_public"])
            def operation():
                return armor.encode_message(crypto.encrypt_and_sign(plaintext, self.identity, recipient))
            def success(armored_text):
                self.armored.setPlainText(armored_text)
                self.status.showMessage("Message encrypted and signed")
            self._start_worker(operation, success, STRINGS["status_encrypting"])
            return

        password, ok = PasswordDialog.get_password(
            self, "Message password", "Password:", confirm=True)
        if not ok:
            return

        recipient_public = None
        if selected == "Password + public key":
            try:
                contacts = [c for c in keys.list_contacts() if c.get("verified")]
            except keys.KeyManagementError as exc:
                self._failure(str(exc))
                return
            choices = [("Me (this identity)", self.identity.box_public)]
            choices.extend((f"{c.get('name') or 'Contact'} ({c['identity_id'][:8]})", bytes(c["box_public"])) for c in contacts)
            choice, ok = QInputDialog.getItem(self, "Encrypt message", "Recipient:", [x[0] for x in choices], 0, False)
            if not ok:
                return
            recipient_public = next(x[1] for x in choices if x[0] == choice)

        mode = "password" if selected == "Password only" else "combined"
        def operation():
            return message_modes.encrypt_message(
                plaintext, mode, password=password, recipient_public=recipient_public)
        def success(armored_text):
            self.armored.setPlainText(armored_text)
            self.status.showMessage("Message encrypted with password" if mode == "password" else "Message encrypted with password and recipient key")
        self._start_worker(operation, success, STRINGS["status_encrypting"])

    def decrypt(self):
        if not self._require_identity():
            return
        self.plaintext.clear()
        text = self.armored.toPlainText().strip()
        if text.startswith(message_modes.BEGIN):
            try:
                metadata = message_modes.inspect_message(text)
            except crypto.CryptoError as exc:
                self._failure(str(exc))
                return
            password, ok = PasswordDialog.get_password(self, "Decrypt message", "Message password:")
            if not ok:
                return
            recipient = self.identity if metadata["header"]["mode"] == "combined" else None
            def operation():
                return message_modes.decrypt_message(text, password, recipient)
            def success(plaintext):
                self.plaintext.setPlainText(plaintext)
                self.status.showMessage("Message decrypted and authenticated")
            self._start_worker(operation, success, STRINGS["status_decrypting"])
            return

        def operation():
            message = armor.decode_message(text)
            # Messages authored by this identity use our own keys as the trust anchor.
            if message.sender_id == self.identity.identity_id:
                pinned_box = self.identity.box_public
                pinned_sign = self.identity.sign_public
            else:
                contact = keys.get_contact(message.sender_id)
                if contact is None:
                    raise crypto.CryptoError(STRINGS["unknown_sender"])
                if not contact.get("verified"):
                    raise crypto.CryptoError("Sender identity is not verified")
                pinned_box = bytes(contact["box_public"])
                pinned_sign = bytes(contact["ed25519_public"])
            if message.sender_box_public != pinned_box or message.sender_sign_public != pinned_sign:
                raise crypto.CryptoError(STRINGS["changed_key"])
            crypto.verify_message(message, pinned_box, pinned_sign)
            return crypto.decrypt_message(message, self.identity)
        def success(plaintext):
            self.plaintext.setPlainText(plaintext)
            self.status.showMessage("Signature verified and message decrypted")
        self._start_worker(operation, success, STRINGS["status_decrypting"])

    def encrypt_to_self(self):
        if not self._require_identity():
            return
        self._selected_contact = {
            "name": "Me", "identity_id": self.identity.identity_id,
            "box_public": self.identity.box_public,
            "ed25519_public": self.identity.sign_public,
            "verified": True,
        }
        self.encrypt()


    def encrypt_file(self):
        if not self._require_identity():
            return
        modes = ["Password only", "Public key", "Password + public key"]
        selected_mode, ok = QInputDialog.getItem(self, "Encrypt file", "Encryption mode:", modes, 0, False)
        if not ok:
            return
        mode = {"Password only": "password", "Public key": "public-key", "Password + public key": "combined"}[selected_mode]
        password = None
        if mode in {"password", "combined"}:
            password, ok = PasswordDialog.get_password(
                self, "File password", "Password:", confirm=True)
            if not ok:
                return
        recipient = None
        if mode in {"public-key", "combined"}:
            try:
                contacts = [c for c in keys.list_contacts() if c.get("verified")]
            except keys.KeyManagementError as exc:
                self._failure(str(exc))
                return
            choices = [("Me (this identity)", self.identity.box_public, self.identity.identity_id)]
            choices.extend((f"{c.get('name') or 'Contact'} ({c['identity_id'][:8]})", bytes(c["box_public"]), c["identity_id"]) for c in contacts)
            selected, ok = QInputDialog.getItem(self, "Encrypt file", "Recipient:", [item[0] for item in choices], 0, False)
            if not ok:
                return
            recipient = next(item for item in choices if item[0] == selected)
        source, _ = QFileDialog.getOpenFileName(self, "Select file to encrypt", "", "All files (*)")
        if not source:
            return
        source_path = Path(source)
        default_output = str(source_path.with_name(source_path.name + ".sealbox"))
        output, _ = QFileDialog.getSaveFileName(self, "Save encrypted file", default_output, "Sealbox encrypted files (*.sealbox);;All files (*)")
        if not output:
            return
        if Path(source).resolve() == Path(output).resolve():
            self._failure("Choose a different output file")
            return
        sender = self.identity
        recipient_public = recipient[1] if recipient else None

        def operation():
            if mode == "public-key":
                # Keep the established v1 signed public-key file format intact.
                crypto.encrypt_file(source, output, sender, recipient_public)
            else:
                file_modes.encrypt_file(source, output, mode, recipient_public=recipient_public, password=password)
            return output

        def success(path):
            QMessageBox.information(self, "Sealbox", f"File encrypted successfully.\n\n{path}")
            self.status.showMessage("File encrypted successfully")

        self._start_worker(operation, success, "Encrypting file…")

    def decrypt_file(self):
        if not self._require_identity():
            return
        source, _ = QFileDialog.getOpenFileName(self, "Select Sealbox encrypted file", "", "Sealbox files (*.sealbox);;All files (*)")
        if not source:
            return
        v2 = False
        try:
            with open(source, "rb") as probe:
                v2 = probe.read(len(file_modes.MAGIC)) == file_modes.MAGIC
            if v2:
                metadata = file_modes.inspect(source)
                mode = metadata["header"]["mode"]
                password = None
                if mode in {"password", "combined"}:
                    password, ok = PasswordDialog.get_password(self, "File password", "Enter file password:")
                    if not ok:
                        return
            else:
                metadata = crypto.inspect_file_header(source)
                header = metadata["header"]
                sender_id = header["sender_id"]
                if sender_id == self.identity.identity_id:
                    trusted_box = self.identity.box_public
                    trusted_sign = self.identity.sign_public
                else:
                    contact = keys.get_contact(sender_id)
                    if contact is None:
                        raise crypto.CryptoError("The sender is not in your contacts")
                    if not contact.get("verified"):
                        raise crypto.CryptoError("The sender contact is not verified")
                    trusted_box = bytes(contact["box_public"])
                    trusted_sign = bytes(contact["ed25519_public"])
        except (crypto.CryptoError, keys.KeyManagementError) as exc:
            self._failure(str(exc))
            return

        source_path = Path(source)
        suggested = str(source_path.with_suffix("")) if source_path.suffix == ".sealbox" else str(source_path.with_name(source_path.name + ".decrypted"))
        output, _ = QFileDialog.getSaveFileName(self, "Save decrypted file", suggested, "All files (*)")
        if not output:
            return
        if Path(source).resolve() == Path(output).resolve():
            self._failure("Choose a different output file")
            return
        recipient = self.identity

        def operation():
            if v2:
                file_modes.decrypt_file(source, output, recipient=recipient, password=password)
            else:
                crypto.decrypt_file(source, output, recipient, trusted_box, trusted_sign)
            return output

        def success(path):
            QMessageBox.information(self, "Sealbox", f"File decrypted and verified successfully.\n\n{path}")
            self.status.showMessage("File decrypted and authenticated")

        self._start_worker(operation, success, "Verifying and decrypting file…")

    def copy_armored(self):
        QApplication.clipboard().setText(self.armored.toPlainText())
        self.status.showMessage(STRINGS["copied"])
        if self.auto_clear:
            self.clipboard_timer.start(60_000)

    def _clear_clipboard(self):
        clipboard = QApplication.clipboard()
        if clipboard.text() == self.armored.toPlainText():
            clipboard.clear()

    def copy_fingerprint(self):
        if self._require_identity():
            QApplication.clipboard().setText(crypto.fingerprint(self.identity.box_public, self.identity.sign_public))
            self.status.showMessage(STRINGS["copied"])

    def toggle_dark(self, checked):
        self.settings.setValue("dark_mode", checked)
        if checked:
            self.setStyleSheet("QWidget { background: #20242a; color: #f2f4f7; } QTextEdit, QListWidget { background: #171a1f; }")
        else:
            self.setStyleSheet("")

    def export_public(self):
        if not self._require_identity():
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export Public Key", "sealbox-public.json", "JSON (*.json)")
        if path:
            Path(path).write_bytes(keys.export_public_identity(self.identity))

    def import_contact(self):
        path, _ = QFileDialog.getOpenFileName(self, "Import Contact", "", "JSON (*.json)")
        if not path:
            return
        try:
            contact = keys.import_public_identity(Path(path).read_bytes())
            contact["name"] = contact["identity_id"][:8]
            contact["verified"] = False
            existing = keys.get_contact(contact["identity_id"])
            if existing:
                if bytes(existing["box_public"]) != contact["box_public"] or bytes(existing["ed25519_public"]) != contact["ed25519_public"]:
                    dialog = FingerprintDialog("Key changed", [("Old", existing["fingerprint"]), ("New", contact["fingerprint"])], self)
                    if dialog.exec() != FingerprintDialog.Accepted:
                        return
                    keys.add_or_replace_contact(contact, accept_changed=True)
                else:
                    keys.add_or_replace_contact(contact)
            else:
                dialog = FingerprintDialog("Verify contact fingerprint", [("Fingerprint", contact["fingerprint"])], self)
                if dialog.exec() != FingerprintDialog.Accepted:
                    return
                contact["verified"] = True
                keys.add_or_replace_contact(contact)
            self._load_contacts()
        except keys.KeyManagementError as exc:
            self._failure(str(exc))

    def export_contact(self):
        if not self._selected_contact:
            QMessageBox.information(self, "Sealbox", "Select a contact first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export Contact", "sealbox-contact.json", "JSON (*.json)")
        if path:
            public = {
                "format": "sealbox-public-identity", "version": 1,
                "identity_id": self._selected_contact["identity_id"],
                "box_public": crypto._b64(bytes(self._selected_contact["box_public"])),
                "ed25519_public": crypto._b64(bytes(self._selected_contact["ed25519_public"])),
                "fingerprint": self._selected_contact["fingerprint"],
            }
            Path(path).write_text(json.dumps(public, sort_keys=True), encoding="utf-8")

    def remove_contact(self):
        if not self._selected_contact:
            return
        if QMessageBox.question(self, "Sealbox", "Remove this contact?") == QMessageBox.Yes:
            keys.remove_contact(self._selected_contact["identity_id"])
            self._selected_contact = None
            self._load_contacts()

    def new_identity(self):
        if QMessageBox.question(self, "Sealbox", "Create and replace the local identity?") != QMessageBox.Yes:
            return
        master, ok = PasswordDialog.get_password(
            self, "New identity", "Master password for the new identity:", confirm=True)
        if not ok:
            return
        def operation():
            identity = crypto.generate_identity()
            keys.store_identity_vault(identity, master, remove_legacy=True)
            return identity
        def success(identity):
            self.identity = identity
            self.status.showMessage("New identity created")
        self._start_worker(operation, success, "Generating identity…")

    def export_backup(self):
        if not self._require_identity():
            return
        passphrase, ok = PasswordDialog.get_password(
            self, "Encrypted Identity Backup", "Backup passphrase:", confirm=True)
        if not ok:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export Identity Backup", "sealbox-backup.sbkey", "Sealbox encrypted identity backup (*.sbkey);;All files (*)")
        if not path:
            return
        def operation():
            return crypto.export_identity_backup(self.identity, passphrase)
        def success(data):
            Path(path).write_bytes(data)
            os.chmod(path, 0o600)
            self.status.showMessage("Identity backup exported")
        self._start_worker(operation, success, "Exporting backup…")

    def change_master_password(self):
        if not self._require_identity():
            return
        old_password, ok = PasswordDialog.get_password(
            self, "Change master password", "Current master password:")
        if not ok:
            return
        new_password, ok = PasswordDialog.get_password(
            self, "Change master password", "New master password:", confirm=True)
        if not ok:
            return
        def operation():
            return keys.change_identity_vault_password(old_password, new_password)
        def success(identity):
            self.status.showMessage("Master password changed")
            QMessageBox.information(self, "Sealbox", "Your identity vault is now protected by the new master password.")
        self._start_worker(operation, success, "Re-encrypting identity vault…")

    def import_backup(self):
        if keys.has_identity_vault() and QMessageBox.question(self, "Import identity backup", "Replace the currently stored identity with the identity from this backup? Make sure you have a backup of the current identity.") != QMessageBox.Yes:
            return
        path, _ = QFileDialog.getOpenFileName(self, "Import Identity Backup", "", "Sealbox encrypted identity backup (*.sbkey);;All files (*)")
        if not path:
            return
        passphrase, ok = PasswordDialog.get_password(self, "Identity Backup", "Backup passphrase:")
        if not ok:
            return
        def operation():
            identity = crypto.import_identity_backup(Path(path).read_bytes(), passphrase)
            keys.store_identity_vault(identity, passphrase, remove_legacy=True)
            return identity
        def success(identity):
            self.identity = identity
            self.status.showMessage("Identity backup imported")
        self._start_worker(operation, success, "Importing backup…")
