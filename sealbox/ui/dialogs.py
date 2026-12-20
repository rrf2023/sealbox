"""Sealbox dialogs, including consistent password entry and generation."""

from __future__ import annotations


from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QDialog, QDialogButtonBox, QFormLayout,
    QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPushButton, QSpinBox,
    QTextEdit, QVBoxLayout,
)

from ..i18n import STRINGS
from ..passwords import generate_password


class FirstRunDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(STRINGS["first_title"])
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(STRINGS["first_run"], self))
        buttons = QDialogButtonBox(QDialogButtonBox.Ok, parent=self)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)


class FingerprintDialog(QDialog):
    def __init__(self, title: str, fingerprints: list[tuple[str, str]], parent=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        layout = QVBoxLayout(self)
        for label, fingerprint in fingerprints:
            layout.addWidget(QLabel(f"{label}:\n{fingerprint}", self))
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel, parent=self)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class TextDialog(QDialog):
    def __init__(self, title: str, text: str = "", parent=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        layout = QVBoxLayout(self)
        field = QTextEdit(self)
        field.setPlainText(text)
        layout.addWidget(field)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel, parent=self)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.field = field


class PasswordGeneratorDialog(QDialog):
    """Generate a high-entropy password using Python's OS-backed secrets API."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Secure password generator")
        self.setMinimumWidth(540)
        self.resize(580, 300)
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.length = QSpinBox(self)
        self.length.setRange(12, 128)
        self.length.setValue(24)
        form.addRow("Password length:", self.length)
        layout.addLayout(form)

        classes = QHBoxLayout()
        self.lower = QCheckBox("Lowercase", self)
        self.upper = QCheckBox("Uppercase", self)
        self.digits = QCheckBox("Digits", self)
        self.symbols = QCheckBox("Symbols", self)
        for control in (self.lower, self.upper, self.digits, self.symbols):
            control.setChecked(True)
            classes.addWidget(control)
        layout.addLayout(classes)

        self.output = QLineEdit(self)
        self.output.setReadOnly(True)
        self.output.setMinimumHeight(38)
        self.output.setEchoMode(QLineEdit.EchoMode.Password)
        layout.addWidget(self.output)
        controls = QHBoxLayout()
        self.show = QCheckBox("Show password", self)
        self.show.toggled.connect(self._toggle_visibility)
        controls.addWidget(self.show)
        controls.addStretch(1)
        regenerate = QPushButton("Generate", self)
        regenerate.clicked.connect(self.generate)
        copy = QPushButton("Copy", self)
        copy.clicked.connect(self.copy_password)
        controls.addWidget(regenerate)
        controls.addWidget(copy)
        layout.addLayout(controls)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel, parent=self)
        buttons.button(QDialogButtonBox.Ok).setText("Use password")
        buttons.accepted.connect(self._accept_if_generated)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.generate()

    def generate(self):
        try:
            self.output.setText(generate_password(
                self.length.value(),
                lowercase=self.lower.isChecked(),
                uppercase=self.upper.isChecked(),
                digits=self.digits.isChecked(),
                symbols=self.symbols.isChecked(),
            ))
        except ValueError as exc:
            QMessageBox.warning(self, "Password generator", str(exc))
            self.output.clear()

    def _toggle_visibility(self, visible: bool):
        self.output.setEchoMode(QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password)

    def copy_password(self):
        password = self.output.text()
        if not password:
            return
        clipboard = QApplication.clipboard()
        clipboard.setText(password)
        # Clear the copied secret after one minute, but do not erase newer clipboard content.
        QTimer.singleShot(60_000, lambda: clipboard.clear() if clipboard.text() == password else None)

    def _accept_if_generated(self):
        if not self.output.text():
            QMessageBox.warning(self, "Password generator", "Generate a password first.")
            return
        self.accept()

    @property
    def password(self) -> str:
        return self.output.text()


class PasswordDialog(QDialog):
    """Uniform password prompt with optional confirmation and generator."""

    def __init__(self, title: str, label: str, *, confirm: bool = False,
                 minimum_length: int = 12, parent=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(540)
        self.resize(580, 245 if confirm else 205)
        self.minimum_length = minimum_length
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.password_edit = QLineEdit(self)
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.setMinimumHeight(36)
        form.addRow(label, self.password_edit)
        self.confirm_edit = None
        if confirm:
            self.confirm_edit = QLineEdit(self)
            self.confirm_edit.setEchoMode(QLineEdit.EchoMode.Password)
            self.confirm_edit.setMinimumHeight(36)
            form.addRow("Confirm password:", self.confirm_edit)
        layout.addLayout(form)

        controls = QHBoxLayout()
        self.show_password = QCheckBox("Show password", self)
        self.show_password.toggled.connect(self._toggle_visibility)
        controls.addWidget(self.show_password)
        controls.addStretch(1)
        generate = QPushButton("Generate…", self)
        generate.clicked.connect(self._generate)
        controls.addWidget(generate)
        layout.addLayout(controls)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel, parent=self)
        buttons.accepted.connect(self._validate_and_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.password_edit.setFocus()

    def _toggle_visibility(self, visible: bool):
        mode = QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password
        self.password_edit.setEchoMode(mode)
        if self.confirm_edit is not None:
            self.confirm_edit.setEchoMode(mode)

    def _generate(self):
        dialog = PasswordGeneratorDialog(self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.password_edit.setText(dialog.password)
            if self.confirm_edit is not None:
                self.confirm_edit.setText(dialog.password)

    def _validate_and_accept(self):
        password = self.password_edit.text()
        if self.minimum_length and len(password) < self.minimum_length:
            QMessageBox.warning(self, "Sealbox", f"Password must be at least {self.minimum_length} characters long.")
            return
        if self.confirm_edit is not None and self.confirm_edit.text() != password:
            QMessageBox.warning(self, "Sealbox", "The passwords do not match.")
            return
        self.accept()

    @property
    def password(self) -> str:
        return self.password_edit.text()

    @staticmethod
    def get_password(parent, title: str, label: str, *, confirm: bool = False,
                     minimum_length: int = 12) -> tuple[str, bool]:
        dialog = PasswordDialog(title, label, confirm=confirm,
                                minimum_length=minimum_length, parent=parent)
        accepted = dialog.exec() == QDialog.DialogCode.Accepted
        return (dialog.password if accepted else "", accepted)
