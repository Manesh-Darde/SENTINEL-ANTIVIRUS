"""Start the Sentinel Antivirus desktop application."""

import sys

from PySide6.QtWidgets import QApplication

from pyshield.ui.main_window import MainWindow
from pyshield.ui.theme import APP_STYLESHEET


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("SENTINEL ANTIVIRUS")
    app.setOrganizationName("SENTINEL")
    app.setStyleSheet(APP_STYLESHEET)

    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())