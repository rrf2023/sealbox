"""Application bootstrap for ``python3 -m sealbox``."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


_APP_ROOT = Path(__file__).resolve().parents[1]
_BUNDLED_SITE_PACKAGES = _APP_ROOT / "python3" / "site-packages"
if _BUNDLED_SITE_PACKAGES.is_dir():
    sys.path.insert(0, str(_BUNDLED_SITE_PACKAGES))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sealbox")
    parser.add_argument("--version", action="store_true")
    parser.add_argument("--screenshot", metavar="FILE", help="save a window screenshot and exit")
    parser.add_argument("--self-test", metavar="FILE", help="run the app smoke test and save a JSON report")
    args = parser.parse_args(argv)
    if args.version:
        print("Sealbox 1.3.0")
        return 0

    from PySide6.QtCore import QTimer, Qt
    from PySide6.QtWidgets import QApplication

    from .ui.main_window import MainWindow

    app = QApplication([sys.argv[0]])
    app.setApplicationName("Sealbox")
    app.setOrganizationName("Sealbox")
    window = MainWindow(screenshot_mode=bool(args.screenshot or args.self_test))

    if args.self_test:
        window.show()
        from .selftest import run_self_test

        return run_self_test(args.self_test, app, window)

    if args.screenshot:
        target = Path(args.screenshot).expanduser()
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            print(f"Could not prepare screenshot path: {exc}", file=sys.stderr)
            return 1

        window.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        if os.name == "nt":
            window.setWindowFlag(Qt.WindowType.WindowStaysOnBottomHint, True)
            window.setWindowFlag(Qt.WindowType.WindowDoesNotAcceptFocus, True)

        window.show()
        frame = 0

        def render_frame() -> None:
            nonlocal frame
            frame += 1
            window.repaint()
            app.processEvents()
            if frame < 120:
                QTimer.singleShot(16, render_frame)
                return
            try:
                screenshot = window.grab()
                if screenshot.isNull() or not screenshot.save(str(target), "PNG"):
                    raise OSError("Qt could not encode the window image")
            except OSError as exc:
                print(f"Could not save screenshot: {exc}", file=sys.stderr)
                app.exit(1)
                return
            app.exit(0)

        QTimer.singleShot(0, render_frame)
    else:
        window.show()

    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
