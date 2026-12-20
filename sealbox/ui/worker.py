"""Reusable Qt worker for cryptographic operations."""

from __future__ import annotations

from typing import Callable, Any

from PySide6.QtCore import QThread, Signal, QObject


class CryptoWorker(QThread):
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, operation: Callable[[], Any], parent: QObject | None = None):
        super().__init__(parent)
        self.operation = operation

    def run(self) -> None:
        try:
            result = self.operation()
            self.succeeded.emit(result)
        except Exception as exc:
            message = str(exc).strip()
            self.failed.emit(message if message and "\n" not in message else "The operation failed")
