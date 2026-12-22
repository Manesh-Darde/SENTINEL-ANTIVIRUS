"""Shared black-and-red colors and Qt styles for Sentinel Antivirus."""

APP_STYLESHEET = """
QWidget {
    color: #FFFFFF;
    font-family: "Segoe UI";
    font-size: 10pt;
}
QMainWindow, QWidget#root, QWidget#content, QStackedWidget {
    background-color: #090909;
}
QWidget#sidebar {
    background-color: #111111;
    border-right: 1px solid #292929;
}
QLabel#brandIcon {
    color: #FFFFFF;
    background-color: #DC2626;
    border-radius: 12px;
    font-size: 17pt;
    font-weight: 700;
}
QLabel#brandName {
    color: #FFFFFF;
    font-size: 15pt;
    font-weight: 700;
}
QLabel#brandCaption, QLabel#muted {
    color: #A3A3A3;
}
QPushButton#navButton {
    color: #A3A3A3;
    background: transparent;
    border: 0;
    border-left: 3px solid transparent;
    border-radius: 8px;
    padding: 11px 13px;
    text-align: left;
}
QPushButton#navButton:hover {
    color: #FFFFFF;
    background-color: #222222;
}
QPushButton#navButton:checked {
    color: #FFFFFF;
    background-color: #2A1515;
    border-left: 3px solid #DC2626;
    font-weight: 600;
}
QPushButton#navButton QLabel#navIcon {
    color: #EF4444;
    font-weight: 700;
}
QPushButton#navButton QLabel#navText {
    color: #A3A3A3;
}
QPushButton#navButton:checked QLabel#navText,
QPushButton#navButton:hover QLabel#navText {
    color: #FFFFFF;
}
QLabel#pageTitle {
    color: #FFFFFF;
    font-size: 23pt;
    font-weight: 700;
}
QLabel#pageSubtitle {
    color: #A3A3A3;
    font-size: 10pt;
}
QFrame#card, QFrame#activityCard, QFrame#placeholderCard {
    background-color: #191919;
    border: 1px solid #303030;
    border-radius: 15px;
}
QLabel#cardTitle {
    color: #A3A3A3;
    font-size: 9pt;
    font-weight: 600;
}
QLabel#metricValue, QLabel#filesScannedValue, QLabel#threatsDetectedValue,
QLabel#scanErrorsValue {
    color: #FFFFFF;
    font-size: 22pt;
    font-weight: 700;
}
QLabel#metricNote {
    color: #A3A3A3;
    font-size: 9pt;
}
QLabel#statusDot {
    color: #737373;
    font-size: 18pt;
}
QLabel#selectedFileNameLabel, QLabel#fileScanResultStatusLabel {
    color: #FFFFFF;
    font-size: 13pt;
    font-weight: 650;
}
QLabel#selectedFilePathLabel, QLabel#selectedFileSizeLabel,
QLabel#fileScanStatusLabel, QLabel#fileScanDetectionLabel,
QLabel#fileScanHashLabel, QLabel#fileScanErrorLabel {
    color: #A3A3A3;
    font-size: 9pt;
}
QLabel#statusValue {
    color: #FFFFFF;
    font-size: 16pt;
    font-weight: 700;
}
QLabel#statusPill {
    color: #A3A3A3;
    background-color: #222222;
    border: 1px solid #404040;
    border-radius: 9px;
    padding: 6px 10px;
    font-size: 9pt;
    font-weight: 700;
}
QLabel#statusPill[active="true"] {
    color: #FCA5A5;
    background-color: #351414;
    border: 1px solid #742020;
}
QPushButton#primaryButton, QPushButton#startMonitoringButton {
    color: #FFFFFF;
    background-color: #DC2626;
    border: 1px solid #EF4444;
    border-radius: 10px;
    padding: 12px 17px;
    font-weight: 650;
}
QPushButton#primaryButton:hover, QPushButton#startMonitoringButton:hover { background-color: #EF4444; }
QPushButton#secondaryButton, QPushButton#chooseMonitorFolderButton,
QPushButton#stopMonitoringButton {
    color: #FFFFFF;
    background-color: #222222;
    border: 1px solid #404040;
    border-radius: 10px;
    padding: 12px 17px;
    font-weight: 600;
}
QPushButton#secondaryButton:hover, QPushButton#chooseMonitorFolderButton:hover,
QPushButton#stopMonitoringButton:hover { background-color: #303030; }
QPushButton#secondaryButton:disabled, QPushButton#primaryButton:disabled,
QPushButton#chooseMonitorFolderButton:disabled, QPushButton#stopMonitoringButton:disabled,
QPushButton#startMonitoringButton:disabled {
    color: #777777;
    background-color: #242424;
    border-color: #383838;
}
QLabel#sectionTitle {
    color: #FFFFFF;
    font-size: 13pt;
    font-weight: 650;
}
QLabel#emptyIcon {
    color: #777777;
    font-size: 22pt;
}
QStatusBar {
    color: #A3A3A3;
    background-color: #090909;
    border-top: 1px solid #292929;
}
QProgressBar {
    color: #FFFFFF;
    background-color: #222222;
    border: 1px solid #404040;
    border-radius: 6px;
    text-align: center;
    min-height: 16px;
}
QProgressBar::chunk {
    background-color: #DC2626;
    border-radius: 5px;
}
QTableWidget {
    color: #FFFFFF;
    background-color: #191919;
    alternate-background-color: #202020;
    gridline-color: #303030;
    border: 0;
    selection-background-color: #521A1A;
}
QHeaderView::section {
    color: #A3A3A3;
    background-color: #191919;
    border: 0;
    border-bottom: 1px solid #383838;
    padding: 7px;
    font-weight: 600;
}
QLineEdit {
    color: #FFFFFF;
    background-color: #191919;
    border: 1px solid #383838;
    border-radius: 8px;
    padding: 9px;
}
"""
