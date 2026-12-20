"""Automated, app-specific smoke test used by the build checker."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from PySide6.QtCore import QEventLoop, QTimer
from PySide6.QtTest import QTest

from . import armor, crypto, file_modes, message_modes
from .ui.worker import CryptoWorker


_SAMPLE = "Sealbox self-test message"


def run_self_test(output_path: str, app: Any, window: Any) -> int:
    steps: list[dict[str, object]] = []
    window.show()
    app.processEvents()

    try:
        window.plaintext.setFocus()
        QTest.keyClicks(window.plaintext, _SAMPLE)
        app.processEvents()
        move_passed = window.plaintext.toPlainText() == _SAMPLE
        move_detail = "scripted composition input reached the message editor"
    except RuntimeError:
        move_passed = False
        move_detail = "could not deliver scripted input to the message editor"
    steps.append({"step": "move", "passed": move_passed, "detail": move_detail})

    result: list[str] = []
    failures: list[str] = []

    def crypto_round_trip() -> str:
        sender = crypto.generate_identity()
        recipient = crypto.generate_identity()
        message = crypto.encrypt_and_sign(_SAMPLE, sender, recipient.box_public)
        decoded = armor.decode_message(armor.encode_message(message))
        crypto.verify_message(decoded, sender.box_public, sender.sign_public)
        if crypto.decrypt_message(decoded, recipient) != _SAMPLE:
            raise ValueError("signed message round trip mismatch")
        password_message = message_modes.encrypt_message(
            _SAMPLE, "password", password="self-test message password")
        if message_modes.decrypt_message(password_message, "self-test message password") != _SAMPLE:
            raise ValueError("password message round trip mismatch")
        combined_message = message_modes.encrypt_message(
            _SAMPLE, "combined", password="self-test message password",
            recipient_public=recipient.box_public)
        if message_modes.decrypt_message(
            combined_message, "self-test message password", recipient) != _SAMPLE:
            raise ValueError("combined message round trip mismatch")
        return _SAMPLE

    worker = CryptoWorker(crypto_round_trip)
    loop = QEventLoop()
    timeout = QTimer()
    timeout.setSingleShot(True)
    timeout.timeout.connect(loop.quit)
    worker.succeeded.connect(lambda value: result.append(value))
    worker.failed.connect(lambda message: failures.append(message))
    worker.finished.connect(loop.quit)
    timeout.start(15000)
    worker.start()
    loop.exec()
    timeout.stop()
    if worker.isRunning():
        worker.wait(30000)
    act_passed = bool(result and result[0] == _SAMPLE and not failures and not worker.isRunning())
    act_detail = (
        "signed, password-only and combined-factor text message round trips passed"
        if act_passed
        else (failures[0] if failures else "signed encryption round trip did not finish successfully")
    )
    steps.append({"step": "act", "passed": act_passed, "detail": act_detail})

    file_passed = False
    file_detail = "file encryption tests did not complete"
    try:
        sender = crypto.generate_identity()
        recipient = crypto.generate_identity()
        payload = (b"Sealbox file self-test\x00" * 50000) + bytes(range(256))
        with tempfile.TemporaryDirectory(prefix="sealbox-selftest-") as directory:
            root = Path(directory)
            source = root / "source.bin"
            source.write_bytes(payload)
            # Preserve the established signed public-key v1 container.
            encrypted = root / "public.sealbox"
            recovered = root / "public.out"
            crypto.encrypt_file(source, encrypted, sender, recipient.box_public)
            crypto.decrypt_file(encrypted, recovered, recipient, sender.box_public, sender.sign_public)
            if recovered.read_bytes() != payload:
                raise ValueError("public-key file round trip mismatch")
            for mode in ("password", "combined"):
                encrypted = root / f"{mode}.sb2"
                recovered = root / f"{mode}.out"
                file_modes.encrypt_file(source, encrypted, mode,
                    recipient_public=recipient.box_public if mode == "combined" else None,
                    password="self-test password phrase")
                file_modes.decrypt_file(encrypted, recovered,
                    recipient=recipient if mode == "combined" else None,
                    password="self-test password phrase")
                if recovered.read_bytes() != payload:
                    raise ValueError(f"{mode} file round trip mismatch")
        file_passed = True
        file_detail = "public-key, password-only, and combined large-file round trips passed"
    except Exception as exc:
        file_detail = f"file encryption self-test failed: {type(exc).__name__}: {exc}"
    steps.append({"step": "files", "passed": file_passed, "detail": file_detail})

    try:
        app.processEvents()
        image = window.grab()
        hud_passed = (
            window.isVisible()
            and window.centralWidget() is not None
            and window.status.isVisible()
            and not image.isNull()
            and image.width() >= 800
            and image.height() >= 500
        )
        hud_detail = (
            f"{image.width()}x{image.height()} Sealbox window, message panes, and status bar rendered"
            if hud_passed
            else "the main window or status display did not render"
        )
    except RuntimeError:
        hud_passed = False
        hud_detail = "the main window could not be captured"
    steps.append({"step": "hud", "passed": hud_passed, "detail": hud_detail})

    report = {"version": 1, "steps": steps}
    target = Path(output_path).expanduser()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"Could not save self-test report: {exc}", file=sys.stderr)
        return 1

    return 0 if all(step["passed"] for step in steps) else 1
