"""Main dashboard window and navigation for Sentinel Antivirus."""

from pathlib import Path

from PySide6.QtCore import QDate, QStandardPaths, QTimer, Qt
from PySide6.QtGui import QCloseEvent

from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QComboBox,
    QCheckBox,
    QDateEdit,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QProgressBar,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
    QHeaderView,
)

from scanner.scan import ScanRecord, ScanReport, ScanStatus
from settings.settings_manager import SettingsManager, SettingsValidationError
from settings.models import ApplicationSettings, ScanSettings
from history.history_store import HistoryStore, HistoryStoreError
from history.models import HistoryRecord
from quarantine.quarantine_manager import QuarantineManager
from pyshield.ui.file_scan_worker import FileScanWorker
from pyshield.ui.monitor_worker import MonitorWorker
from pyshield.ui.scan_worker import ScanWorker
from pyshield.ui.quarantine_worker import QuarantineWorker


_MAX_DISPLAYED_RESULTS = 500


class MainWindow(QMainWindow):
    """The primary Sentinel Antivirus window."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("SENTINEL ANTIVIRUS")
        self.setMinimumSize(1040, 700)
        self.resize(1240, 800)

        root = QWidget()
        root.setObjectName("root")
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        self._nav_buttons: list[QPushButton] = []
        self._scan_worker: ScanWorker | None = None
        self._file_scan_worker: FileScanWorker | None = None
        self._quarantine_worker: QuarantineWorker | None = None
        self._quarantine_manager = QuarantineManager()
        self._settings_manager = SettingsManager()
        self._application_settings = self._settings_manager.get_application_settings()
        self._scan_settings = self._settings_manager.get_scan_settings()
        self._monitored_folder = self._settings_manager.get_monitored_folder()
        self._history_store = HistoryStore()
        self._active_scan_source = "QUICK_SCAN"
        self._last_file_scan_record: ScanRecord | None = None
        self._displayed_scan_records: dict[int, ScanRecord] = {}
        self._selected_scan_file: Path | None = None
        self._monitor_worker: MonitorWorker | None = None
        self._monitoring_active = False
        if not self._monitored_folder:
            self._monitored_folder = ""
        self._current_scanned = 0
        self._current_threats = 0
        self._current_errors = 0
        self._scan_scanned = 0
        self._scan_threats = 0
        self._scan_errors = 0
        self._monitor_scanned = 0
        self._monitor_threats = 0
        self._monitor_errors = 0
        self._close_when_workers_finish = False
        self._force_closing = False
        self._closing = False
        self._displayed_results = 0
        self._pages = QStackedWidget()
        root_layout.addWidget(self._build_sidebar())
        root_layout.addWidget(self._pages, 1)

        self._pages.addWidget(self._build_dashboard())
        self._pages.addWidget(self._build_file_scanner_page())
        self._pages.addWidget(self._build_quarantine_page())
        self._pages.addWidget(self._build_scan_history_page())
        self._pages.addWidget(self._build_settings_page())

        self.setCentralWidget(root)
        self.statusBar().showMessage("Ready — no scans have been run in this session.")
        self._select_page(0)

    def _build_sidebar(self) -> QWidget:
        sidebar = QWidget()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(228)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(18, 22, 18, 18)
        layout.setSpacing(8)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(11)
        icon = QLabel("S")
        icon.setObjectName("brandIcon")
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon.setFixedSize(40, 40)
        brand_text = QVBoxLayout()
        brand_text.setSpacing(1)
        name = QLabel("SENTINEL")
        name.setObjectName("brandName")
        caption = QLabel("ANTIVIRUS")
        caption.setObjectName("brandCaption")
        caption.setStyleSheet("font-size: 8pt; letter-spacing: 1px;")
        brand_text.addWidget(name)
        brand_text.addWidget(caption)
        brand_row.addWidget(icon)
        brand_row.addLayout(brand_text)
        brand_row.addStretch(1)
        layout.addLayout(brand_row)
        layout.addSpacing(28)

        section_label = QLabel("PROTECTION")
        section_label.setObjectName("muted")
        section_label.setStyleSheet("font-size: 8pt; font-weight: 700; letter-spacing: 1px;")
        layout.addWidget(section_label)

        nav_items = (
            ("◈", "Dashboard", 0),
            ("⌕", "File Scanner", 1),
            ("▣", "Quarantine", 2),
            ("◷", "Scan History", 3),
            ("⚙", "Settings", 4),
        )
        for glyph, label, page_index in nav_items:
            button = QPushButton()
            button.setObjectName("navButton")
            button.setCheckable(True)
            button.setMinimumHeight(42)
            nav_layout = QHBoxLayout(button)
            nav_layout.setContentsMargins(10, 4, 8, 4)
            nav_layout.setSpacing(12)
            icon_label = QLabel(glyph)
            icon_label.setObjectName("navIcon")
            icon_label.setFixedWidth(18)
            text_label = QLabel(label)
            text_label.setObjectName("navText")
            nav_layout.addWidget(icon_label)
            nav_layout.addWidget(text_label)
            nav_layout.addStretch(1)
            button.clicked.connect(lambda _checked=False, index=page_index: self._select_page(index))
            self._nav_buttons.append(button)
            layout.addWidget(button)

        layout.addStretch(1)
        footer = QLabel("LOCAL-FIRST\nYour files stay on this device")
        footer.setObjectName("muted")
        footer.setStyleSheet("font-size: 9pt; line-height: 1.4;")
        layout.addWidget(footer)
        return sidebar

    def _build_dashboard(self) -> QWidget:
        page = QWidget()
        page.setObjectName("content")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(34, 30, 34, 25)
        layout.setSpacing(16)

        header = QHBoxLayout()
        title_block = QVBoxLayout()
        title_block.setSpacing(5)
        title = QLabel("Security overview")
        title.setObjectName("pageTitle")
        subtitle = QLabel("A clear view of your device's protection status.")
        subtitle.setObjectName("pageSubtitle")
        title_block.addWidget(title)
        title_block.addWidget(subtitle)
        header.addLayout(title_block)
        header.addStretch(1)
        status_pill = QLabel("●  MONITORING OFF")
        status_pill.setObjectName("statusPill")
        status_pill.setProperty("active", False)
        self._monitor_status_pill = status_pill
        header.addWidget(status_pill, alignment=Qt.AlignmentFlag.AlignTop)
        layout.addLayout(header)

        layout.addWidget(self._build_protection_card())

        metrics = QHBoxLayout()
        metrics.setSpacing(15)
        metrics.addWidget(self._build_metric_card("TOTAL FILES SCANNED", "0", "Scans + live monitoring", "▤"))
        metrics.addWidget(self._build_metric_card("THREATS DETECTED", "0", "Scans + live monitoring", "◇"))
        metrics.addWidget(self._build_metric_card("SCAN ERRORS", "0", "Scans + live monitoring", "!"))
        layout.addLayout(metrics)

        actions_title = QLabel("Quick actions")
        actions_title.setObjectName("sectionTitle")
        layout.addWidget(actions_title)
        actions = QHBoxLayout()
        actions.setSpacing(12)
        quick_scan = QPushButton("▶   Quick scan")
        quick_scan.setObjectName("primaryButton")
        quick_scan.setFixedHeight(44)
        quick_scan.clicked.connect(self._start_quick_scan)
        custom_scan = QPushButton("＋   Custom scan")
        custom_scan.setObjectName("secondaryButton")
        custom_scan.setFixedHeight(44)
        custom_scan.clicked.connect(self._choose_custom_folder)
        actions.addWidget(quick_scan)
        actions.addWidget(custom_scan)
        quick_scan.setMinimumWidth(180)
        custom_scan.setMinimumWidth(180)
        actions.setAlignment(Qt.AlignmentFlag.AlignLeft)
        actions.addStretch(1)
        layout.addLayout(actions)

        self._scan_progress_label = QLabel("Ready to scan a selected folder.")
        self._scan_progress_label.setObjectName("metricNote")
        self._scan_progress = QProgressBar()
        self._scan_progress.setRange(0, 100)
        self._scan_progress.setValue(0)
        self._scan_progress.setTextVisible(True)
        self._scan_progress.hide()
        layout.addWidget(self._scan_progress_label)
        layout.addWidget(self._scan_progress)

        layout.addWidget(self._build_monitoring_card())
        activity_header = QHBoxLayout()
        activity_title = QLabel("Recent activity")
        activity_title.setObjectName("sectionTitle")
        activity_header.addWidget(activity_title)
        activity_header.addStretch(1)
        activity_header.addWidget(self._muted_label("Latest scan and protection events"))
        layout.addLayout(activity_header)
        layout.addWidget(self._build_activity_card(), 1)
        return page

    def _build_monitoring_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        card.setFixedHeight(118)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(9)

        header = QHBoxLayout()
        title = QLabel("Real-time folder monitoring")
        title.setObjectName("sectionTitle")
        self._monitoring_state_label = QLabel("Stopped")
        self._monitoring_state_label.setObjectName("monitoringStateLabel")
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(self._monitoring_state_label)
        layout.addLayout(header)

        self._monitored_folder_label = QLabel(
            self._monitored_folder if self._monitored_folder else "No folder selected"
        )
        self._monitored_folder_label.setObjectName("monitoredFolderLabel")
        self._monitored_folder_label.setWordWrap(True)
        layout.addWidget(self._monitored_folder_label)

        controls = QHBoxLayout()
        controls.setAlignment(Qt.AlignmentFlag.AlignLeft)
        controls.setSpacing(10)
        self._choose_monitor_folder_button = QPushButton("Choose folder")
        self._choose_monitor_folder_button.setObjectName("chooseMonitorFolderButton")
        self._choose_monitor_folder_button.clicked.connect(self._choose_monitor_folder)
        self._choose_monitor_folder_button.setFixedHeight(44)
        self._start_monitor_button = QPushButton("Start monitoring")
        self._start_monitor_button.setObjectName("startMonitoringButton")
        self._start_monitor_button.clicked.connect(self._start_monitoring)
        self._start_monitor_button.setFixedHeight(44)
        self._stop_monitor_button = QPushButton("Stop monitoring")
        self._stop_monitor_button.setObjectName("stopMonitoringButton")
        self._stop_monitor_button.clicked.connect(self._stop_monitoring)
        self._stop_monitor_button.setFixedHeight(44)
        self._stop_monitor_button.setEnabled(False)
        controls.addWidget(self._choose_monitor_folder_button)
        controls.addWidget(self._start_monitor_button)
        controls.addWidget(self._stop_monitor_button)
        controls.addStretch(1)
        layout.addLayout(controls)
        return card

    def _build_protection_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        card.setMinimumHeight(82)
        card.setMaximumHeight(82)
        layout = QHBoxLayout(card)
        layout.setContentsMargins(22, 19, 22, 19)
        layout.setSpacing(15)

        icon = QLabel("!")
        icon.setObjectName("statusDot")
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon.setFixedSize(42, 42)
        icon.setStyleSheet("background-color: #242424; border-radius: 12px;")
        layout.addWidget(icon)

        text_layout = QVBoxLayout()
        text_layout.setSpacing(4)
        state = QLabel("Real-time protection is off")
        state.setObjectName("statusValue")
        description = QLabel("Folder monitoring has not been configured or started.")
        description.setObjectName("metricNote")
        text_layout.addWidget(state)
        text_layout.addWidget(description)
        self._protection_icon = icon
        self._protection_state = state
        self._protection_description = description
        layout.addLayout(text_layout)
        layout.addStretch(1)
        return card

    def _build_metric_card(self, heading: str, value: str, note: str, icon_text: str) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        card.setFixedHeight(118)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(18, 16, 18, 17)
        layout.setSpacing(9)

        top = QHBoxLayout()
        title = QLabel(heading)
        title.setObjectName("cardTitle")
        icon = QLabel(icon_text)
        icon.setStyleSheet("color: #EF4444; font-size: 16pt; font-weight: 700;")
        top.addWidget(title)
        top.addStretch(1)
        top.addWidget(icon)
        layout.addLayout(top)

        count = QLabel(value)
        count.setObjectName("metricValue")
        value_object_names = {
            "TOTAL FILES SCANNED": "filesScannedValue",
            "THREATS DETECTED": "threatsDetectedValue",
            "SCAN ERRORS": "scanErrorsValue",
        }
        if heading in value_object_names:
            count.setObjectName(value_object_names[heading])
        detail = QLabel(note)
        detail.setObjectName("metricNote")
        if heading == "TOTAL FILES SCANNED":
            self._files_scanned_value = count
        elif heading == "THREATS DETECTED":
            self._threats_detected_value = count
        elif heading == "SCAN ERRORS":
            self._scan_errors_value = count
        layout.addWidget(count)
        layout.addWidget(detail)
        return card

    def _build_activity_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("activityCard")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 17, 20, 17)
        layout.setSpacing(10)

        self._activity_empty_label = QLabel("No scan results yet. Start a folder scan to see file hashes and matches.")
        self._activity_empty_label.setObjectName("metricNote")
        self._activity_empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._activity_summary_label = QLabel()
        self._activity_summary_label.setObjectName("metricNote")
        self._activity_summary_label.setObjectName("activitySummaryLabel")
        self._activity_summary_label.hide()
        self._results_table = QTableWidget(0, 3)
        self._results_table.setHorizontalHeaderLabels(["File path", "Result", "SHA-256"])
        self._results_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self._results_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self._results_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self._results_table.verticalHeader().setVisible(False)
        self._results_table.setAlternatingRowColors(True)
        self._results_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._results_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._results_table.hide()
        self._results_table.itemSelectionChanged.connect(self._update_dashboard_quarantine_button)
        layout.addWidget(self._activity_empty_label)
        layout.addWidget(self._activity_summary_label)
        layout.addWidget(self._results_table, 1)
        self._dashboard_quarantine_button = QPushButton("Quarantine Selected Detected Result")
        self._dashboard_quarantine_button.setObjectName("primaryButton")
        self._dashboard_quarantine_button.setEnabled(False)
        self._dashboard_quarantine_button.clicked.connect(self._quarantine_selected_dashboard_result)
        self._dashboard_quarantine_button.setFixedHeight(44)
        layout.addWidget(self._dashboard_quarantine_button)
        return card

    def _build_file_scanner_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("content")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(34, 30, 34, 25)
        layout.setSpacing(18)

        heading = QLabel("File Scanner")
        heading.setObjectName("pageTitle")
        subtitle = QLabel("Select one file and compare its SHA-256 hash against the local signature database.")
        subtitle.setObjectName("pageSubtitle")
        layout.addWidget(heading)
        layout.addWidget(subtitle)

        file_card = QFrame()
        file_card.setObjectName("card")
        file_layout = QVBoxLayout(file_card)
        file_layout.setContentsMargins(20, 18, 20, 18)
        file_layout.setSpacing(10)

        controls = QHBoxLayout()
        self._select_file_button = QPushButton("Select File")
        self._select_file_button.setObjectName("secondaryButton")
        self._select_file_button.clicked.connect(self._choose_file_to_scan)

        self._scan_selected_file_button = QPushButton("Scan File")
        self._scan_selected_file_button.setObjectName("primaryButton")
        self._scan_selected_file_button.setEnabled(False)
        self._scan_selected_file_button.clicked.connect(self._start_selected_file_scan)

        controls.addWidget(self._select_file_button)
        controls.addWidget(self._scan_selected_file_button)
        controls.addStretch(1)
        file_layout.addLayout(controls)

        self._selected_file_name_label = QLabel("No file selected")
        self._selected_file_name_label.setObjectName("sectionTitle")
        self._selected_file_name_label.setObjectName("selectedFileNameLabel")
        self._selected_file_path_label = QLabel("Absolute path: —")
        self._selected_file_path_label.setObjectName("metricNote")
        self._selected_file_path_label.setObjectName("selectedFilePathLabel")
        self._selected_file_path_label.setWordWrap(True)
        self._selected_file_size_label = QLabel("Size: —")
        self._selected_file_size_label.setObjectName("metricNote")
        self._selected_file_size_label.setObjectName("selectedFileSizeLabel")

        file_layout.addWidget(self._selected_file_name_label)
        file_layout.addWidget(self._selected_file_path_label)
        file_layout.addWidget(self._selected_file_size_label)
        layout.addWidget(file_card)

        progress_card = QFrame()
        progress_card.setObjectName("card")
        progress_layout = QVBoxLayout(progress_card)
        progress_layout.setContentsMargins(20, 16, 20, 16)
        progress_layout.setSpacing(10)

        self._file_scan_status_label = QLabel("Ready. Select a file to begin.")
        self._file_scan_status_label.setObjectName("metricNote")
        self._file_scan_status_label.setObjectName("fileScanStatusLabel")
        self._file_scan_progress = QProgressBar()
        self._file_scan_progress.setRange(0, 1)
        self._file_scan_progress.setValue(0)
        self._file_scan_progress.setTextVisible(True)
        self._file_scan_progress.setFormat("Waiting for a file")

        progress_layout.addWidget(self._file_scan_status_label)
        progress_layout.addWidget(self._file_scan_progress)
        layout.addWidget(progress_card)

        result_card = QFrame()
        result_card.setObjectName("card")
        result_layout = QVBoxLayout(result_card)
        result_layout.setContentsMargins(20, 18, 20, 18)
        result_layout.setSpacing(10)

        self._file_status_label = QLabel("Status: —")
        self._file_status_label.setObjectName("statusValue")
        self._file_status_label.setObjectName("fileScanResultStatusLabel")
        self._file_detection_label = QLabel("Detection name: —")
        self._file_detection_label.setObjectName("metricNote")
        self._file_detection_label.setObjectName("fileScanDetectionLabel")
        self._file_hash_label = QLabel("SHA-256: —")
        self._file_hash_label.setObjectName("metricNote")
        self._file_hash_label.setObjectName("fileScanHashLabel")
        self._file_hash_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._file_error_label = QLabel("Error: —")
        self._file_error_label.setObjectName("metricNote")
        self._file_error_label.setObjectName("fileScanErrorLabel")
        self._file_error_label.setWordWrap(True)

        result_layout.addWidget(self._file_status_label)
        result_layout.addWidget(self._file_detection_label)
        result_layout.addWidget(self._file_hash_label)
        result_layout.addWidget(self._file_error_label)
        self._file_quarantine_button = QPushButton("Quarantine Detected File")
        self._file_quarantine_button.setObjectName("primaryButton")
        self._file_quarantine_button.setEnabled(False)
        self._file_quarantine_button.clicked.connect(self._quarantine_last_file_scan)
        result_layout.addWidget(self._file_quarantine_button)
        layout.addWidget(result_card, 1)
        return page

    def _build_quarantine_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("content")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(34, 30, 34, 25)
        layout.setSpacing(18)

        heading = QLabel("Quarantine")
        heading.setObjectName("pageTitle")
        subtitle = QLabel("Review explicitly quarantined files. Restore and permanent deletion require confirmation.")
        subtitle.setObjectName("pageSubtitle")
        layout.addWidget(heading)
        layout.addWidget(subtitle)

        card = QFrame()
        card.setObjectName("card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(18, 16, 18, 16)
        card_layout.setSpacing(12)

        controls = QHBoxLayout()
        self._quarantine_refresh_button = QPushButton("Refresh")
        self._quarantine_refresh_button.setObjectName("secondaryButton")
        self._quarantine_refresh_button.clicked.connect(self._refresh_quarantine_page)
        self._quarantine_restore_button = QPushButton("Restore")
        self._quarantine_restore_button.setObjectName("secondaryButton")
        self._quarantine_restore_button.setEnabled(False)
        self._quarantine_restore_button.clicked.connect(self._restore_selected_quarantine)
        self._quarantine_delete_button = QPushButton("Permanently Delete")
        self._quarantine_delete_button.setObjectName("primaryButton")
        self._quarantine_delete_button.setEnabled(False)
        self._quarantine_delete_button.clicked.connect(self._permanently_delete_selected_quarantine)
        controls.addWidget(self._quarantine_refresh_button)
        controls.addWidget(self._quarantine_restore_button)
        controls.addWidget(self._quarantine_delete_button)
        controls.addStretch(1)
        card_layout.addLayout(controls)

        self._quarantine_table = QTableWidget(0, 8)
        self._quarantine_table.setObjectName("quarantineTable")
        self._quarantine_table.setHorizontalHeaderLabels([
            "ID", "Filename", "Original Path", "SHA-256", "Detection", "Timestamp", "Status", "Quarantine Path",
        ])
        self._quarantine_table.setColumnHidden(0, True)
        self._quarantine_table.setColumnHidden(7, True)
        self._quarantine_table.verticalHeader().setVisible(False)
        self._quarantine_table.setAlternatingRowColors(True)
        self._quarantine_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._quarantine_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._quarantine_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._quarantine_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self._quarantine_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self._quarantine_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self._quarantine_table.itemSelectionChanged.connect(self._update_quarantine_action_buttons)
        card_layout.addWidget(self._quarantine_table, 1)
        layout.addWidget(card, 1)

        self._refresh_quarantine_page()
        return page

    def _build_scan_history_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("content")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(34, 30, 34, 25)
        layout.setSpacing(16)

        heading = QLabel("Scan History")
        heading.setObjectName("pageTitle")
        subtitle = QLabel("Completed file and folder scan results stored locally.")
        subtitle.setObjectName("pageSubtitle")
        layout.addWidget(heading)
        layout.addWidget(subtitle)

        card = QFrame()
        card.setObjectName("card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(18, 16, 18, 16)
        card_layout.setSpacing(12)

        filters = QHBoxLayout()
        filters.setSpacing(10)
        self._history_search = QLineEdit()
        self._history_search.setPlaceholderText("Search filename or path")
        self._history_search.setClearButtonEnabled(True)
        self._history_search.textChanged.connect(self._refresh_scan_history_page)

        self._history_status_filter = QComboBox()
        self._history_status_filter.addItems(["ALL", "DETECTED", "NO_KNOWN_MATCH", "ERROR"])
        self._history_status_filter.currentTextChanged.connect(self._refresh_scan_history_page)

        self._history_from_date = QDateEdit()
        self._history_from_date.setCalendarPopup(True)
        self._history_from_date.setDisplayFormat("yyyy-MM-dd")
        self._history_from_date.setDate(QDate(2000, 1, 1))
        self._history_from_date.dateChanged.connect(self._refresh_scan_history_page)

        self._history_to_date = QDateEdit()
        self._history_to_date.setCalendarPopup(True)
        self._history_to_date.setDisplayFormat("yyyy-MM-dd")
        self._history_to_date.setDate(QDate.currentDate())
        self._history_to_date.dateChanged.connect(self._refresh_scan_history_page)

        filters.addWidget(self._history_search, 2)
        filters.addWidget(self._history_status_filter)
        filters.addWidget(QLabel("From"))
        filters.addWidget(self._history_from_date)
        filters.addWidget(QLabel("To"))
        filters.addWidget(self._history_to_date)
        card_layout.addLayout(filters)

        actions = QHBoxLayout()
        self._history_refresh_button = QPushButton("Refresh")
        self._history_refresh_button.setObjectName("secondaryButton")
        self._history_refresh_button.clicked.connect(self._refresh_scan_history_page)
        self._history_details_button = QPushButton("View Details")
        self._history_details_button.setObjectName("secondaryButton")
        self._history_details_button.setEnabled(False)
        self._history_details_button.clicked.connect(self._show_selected_history_details)
        self._history_clear_button = QPushButton("Clear History")
        self._history_clear_button.setObjectName("primaryButton")
        self._history_clear_button.clicked.connect(self._clear_scan_history)
        actions.addWidget(self._history_refresh_button)
        actions.addWidget(self._history_details_button)
        actions.addWidget(self._history_clear_button)
        actions.addStretch(1)
        card_layout.addLayout(actions)

        self._history_table = QTableWidget(0, 9)
        self._history_table.setObjectName("historyTable")
        self._history_table.setHorizontalHeaderLabels([
            "ID", "Filename", "Status", "Source", "Timestamp", "SHA-256", "Detection", "Path", "Error",
        ])
        self._history_table.setColumnHidden(0, True)
        self._history_table.verticalHeader().setVisible(False)
        self._history_table.setAlternatingRowColors(True)
        self._history_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._history_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._history_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._history_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self._history_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self._history_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self._history_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self._history_table.horizontalHeader().setSectionResizeMode(7, QHeaderView.ResizeMode.Stretch)
        self._history_table.itemSelectionChanged.connect(self._update_history_details_button)
        self._history_table.doubleClicked.connect(self._show_history_details_for_index)
        card_layout.addWidget(self._history_table, 1)

        self._history_empty_label = QLabel("No scan history records match the current filters.")
        self._history_empty_label.setObjectName("metricNote")
        self._history_empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        card_layout.addWidget(self._history_empty_label)
        layout.addWidget(card, 1)

        self._history_records: dict[int, HistoryRecord] = {}
        self._refresh_scan_history_page()
        return page

    def _record_scan_history(self, record: ScanRecord, source: str) -> None:
        try:
            self._history_store.add(record, source)
        except HistoryStoreError as exc:
            self.statusBar().showMessage(f"Scan history was not saved: {exc}", 10000)

    def _show_history_details_for_index(self, _index: object) -> None:
        self._show_selected_history_details()

    def _refresh_scan_history_page(self, *_args: object) -> None:
        search = self._history_search.text()
        status = self._history_status_filter.currentText()
        from_date = self._history_from_date.date().toString("yyyy-MM-dd")
        to_date = self._history_to_date.date().toString("yyyy-MM-dd")
        try:
            records = self._history_store.list_records(search, status, from_date, to_date)
        except HistoryStoreError as exc:
            records = []
            self._history_empty_label.setText(f"History database error: {exc}")
            self._history_empty_label.show()

        self._history_records = {record.id: record for record in records}
        self._history_table.setRowCount(0)
        for record in records:
            row = self._history_table.rowCount()
            self._history_table.insertRow(row)
            values = (
                str(record.id),
                record.filename,
                record.scan_status,
                record.scan_source,
                record.scan_timestamp,
                record.sha256,
                record.detection_name,
                record.file_path,
                record.error_message,
            )
            for column, value in enumerate(values):
                self._history_table.setItem(row, column, QTableWidgetItem(value))

        empty = not records
        self._history_empty_label.setVisible(empty)
        self._history_details_button.setEnabled(False)

    def _selected_history_id(self) -> int | None:
        row = self._history_table.currentRow()
        if row < 0:
            return None
        item = self._history_table.item(row, 0)
        if item is None:
            return None
        try:
            return int(item.text())
        except ValueError:
            return None

    def _update_history_details_button(self) -> None:
        self._history_details_button.setEnabled(self._selected_history_id() is not None)

    def _show_selected_history_details(self) -> None:
        record_id = self._selected_history_id()
        if record_id is None:
            return
        record = self._history_records.get(record_id)
        if record is None:
            return

        dialog = QDialog(self)
        dialog.setWindowTitle("Scan Result Details")
        dialog.setMinimumWidth(620)
        layout = QVBoxLayout(dialog)
        form = QFormLayout()
        form.addRow("Filename:", QLabel(record.filename))
        form.addRow("Status:", QLabel(record.scan_status))
        form.addRow("Source:", QLabel(record.scan_source))
        form.addRow("Timestamp:", QLabel(record.scan_timestamp))
        hash_label = QLabel(record.sha256 or "—")
        hash_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        form.addRow("SHA-256:", hash_label)
        form.addRow("Detection:", QLabel(record.detection_name or "—"))
        path_label = QLabel(record.file_path)
        path_label.setWordWrap(True)
        path_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        form.addRow("Path:", path_label)
        error_label = QLabel(record.error_message or "—")
        error_label.setWordWrap(True)
        form.addRow("Error:", error_label)
        layout.addLayout(form)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.exec()

    def _clear_scan_history(self) -> None:
        answer = QMessageBox.warning(
            self,
            "Clear Scan History",
            "Clear all Sentinel scan-history records? Actual scanned files and quarantine records will not be changed.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            removed = self._history_store.clear()
            self._refresh_scan_history_page()
            self.statusBar().showMessage(f"Cleared {removed} scan-history record(s).", 10000)
        except HistoryStoreError as exc:
            QMessageBox.critical(self, "Clear History Failed", str(exc))

    def _build_settings_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("content")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(34, 30, 34, 25)
        layout.setSpacing(16)

        heading = QLabel("Settings")
        heading.setObjectName("pageTitle")
        subtitle = QLabel("Application preferences, scan behaviour, exclusions and monitoring configuration.")
        subtitle.setObjectName("pageSubtitle")
        layout.addWidget(heading)
        layout.addWidget(subtitle)

        general_card = QFrame()
        general_card.setObjectName("card")
        general_layout = QVBoxLayout(general_card)
        general_layout.setContentsMargins(18, 16, 18, 16)
        general_layout.setSpacing(10)
        general_title = QLabel("General Settings")
        general_title.setObjectName("sectionTitle")
        general_layout.addWidget(general_title)

        self._show_status_notifications_check = QCheckBox("Show scan-status notifications")
        self._show_status_notifications_check.setChecked(self._application_settings.show_status_notifications)
        self._confirm_quarantine_check = QCheckBox("Confirm before quarantine")
        self._confirm_quarantine_check.setChecked(True)
        self._confirm_quarantine_check.setEnabled(False)
        self._confirm_restore_check = QCheckBox("Confirm before restore")
        self._confirm_restore_check.setChecked(True)
        self._confirm_restore_check.setEnabled(False)
        self._confirm_delete_check = QCheckBox("Confirm before permanent delete")
        self._confirm_delete_check.setChecked(True)
        self._confirm_delete_check.setEnabled(False)
        general_layout.addWidget(self._show_status_notifications_check)
        general_layout.addWidget(self._confirm_quarantine_check)
        general_layout.addWidget(self._confirm_restore_check)
        general_layout.addWidget(self._confirm_delete_check)

        scan_card = QFrame()
        scan_card.setObjectName("card")
        scan_layout = QVBoxLayout(scan_card)
        scan_layout.setContentsMargins(18, 16, 18, 16)
        scan_layout.setSpacing(10)
        scan_title = QLabel("Scan Settings")
        scan_title.setObjectName("sectionTitle")
        scan_layout.addWidget(scan_title)
        self._skip_symlinks_check = QCheckBox("Skip symbolic links and Windows junctions")
        self._skip_symlinks_check.setChecked(self._scan_settings.skip_symlinks)
        self._skip_symlinks_check.setEnabled(False)
        self._verify_hashes_check = QCheckBox("Verify SHA-256 hashes during quarantine and restore")
        self._verify_hashes_check.setChecked(self._scan_settings.verify_hashes)
        self._verify_hashes_check.setEnabled(False)
        scan_layout.addWidget(self._skip_symlinks_check)
        scan_layout.addWidget(self._verify_hashes_check)

        config_layout = QHBoxLayout()
        config_layout.setSpacing(12)
        config_layout.addWidget(general_card)
        config_layout.addWidget(scan_card)
        layout.addLayout(config_layout)

        exclusions_card = QFrame()
        exclusions_card.setObjectName("card")
        exclusions_layout = QVBoxLayout(exclusions_card)
        exclusions_layout.setContentsMargins(18, 16, 18, 16)
        exclusions_layout.setSpacing(10)
        exclusions_title = QLabel("Exclusions")
        exclusions_title.setObjectName("sectionTitle")
        exclusions_layout.addWidget(exclusions_title)

        exclusion_controls = QHBoxLayout()
        self._add_file_exclusion_button = QPushButton("Add File Exclusion")
        self._add_file_exclusion_button.setObjectName("secondaryButton")
        self._add_file_exclusion_button.clicked.connect(self._add_file_exclusion)
        self._add_folder_exclusion_button = QPushButton("Add Folder Exclusion")
        self._add_folder_exclusion_button.setObjectName("secondaryButton")
        self._add_folder_exclusion_button.clicked.connect(self._add_folder_exclusion)
        self._remove_exclusion_button = QPushButton("Remove Selected")
        self._remove_exclusion_button.setObjectName("primaryButton")
        self._remove_exclusion_button.setEnabled(False)
        self._remove_exclusion_button.clicked.connect(self._remove_selected_exclusion)
        exclusion_controls.addWidget(self._add_file_exclusion_button)
        exclusion_controls.addWidget(self._add_folder_exclusion_button)
        exclusion_controls.addWidget(self._remove_exclusion_button)
        exclusion_controls.addStretch(1)
        exclusions_layout.addLayout(exclusion_controls)

        self._exclusions_table = QTableWidget(0, 3)
        self._exclusions_table.setObjectName("exclusionsTable")
        self._exclusions_table.setHorizontalHeaderLabels(["ID", "Type", "Normalized Absolute Path"])
        self._exclusions_table.setColumnHidden(0, True)
        self._exclusions_table.verticalHeader().setVisible(False)
        self._exclusions_table.setAlternatingRowColors(True)
        self._exclusions_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._exclusions_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._exclusions_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._exclusions_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self._exclusions_table.itemSelectionChanged.connect(self._update_remove_exclusion_button)
        exclusions_layout.addWidget(self._exclusions_table)
        layout.addWidget(exclusions_card)

        monitoring_card = QFrame()
        monitoring_card.setObjectName("card")
        monitoring_layout = QVBoxLayout(monitoring_card)
        monitoring_layout.setContentsMargins(18, 16, 18, 16)
        monitoring_layout.setSpacing(10)
        monitoring_title = QLabel("Monitoring Settings")
        monitoring_title.setObjectName("sectionTitle")
        monitoring_layout.addWidget(monitoring_title)
        self._configured_monitor_folder_label = QLabel(
            f"Configured folder: {self._monitored_folder or 'None'}"
        )
        self._configured_monitor_folder_label.setObjectName("metricNote")
        self._configured_monitor_folder_label.setWordWrap(True)
        monitoring_layout.addWidget(self._configured_monitor_folder_label)

        monitoring_controls = QHBoxLayout()
        self._choose_configured_monitor_button = QPushButton("Choose Monitoring Folder")
        self._choose_configured_monitor_button.setObjectName("secondaryButton")
        self._choose_configured_monitor_button.clicked.connect(self._choose_configured_monitor_folder)
        self._clear_configured_monitor_button = QPushButton("Clear Monitoring Folder")
        self._clear_configured_monitor_button.setObjectName("secondaryButton")
        self._clear_configured_monitor_button.clicked.connect(self._clear_configured_monitor_folder)
        monitoring_controls.addWidget(self._choose_configured_monitor_button)
        monitoring_controls.addWidget(self._clear_configured_monitor_button)
        monitoring_controls.addStretch(1)
        monitoring_layout.addLayout(monitoring_controls)
        layout.addWidget(monitoring_card)

        actions = QHBoxLayout()
        save_button = QPushButton("Save Settings")
        save_button.setObjectName("primaryButton")
        save_button.clicked.connect(self._save_application_settings)
        reset_button = QPushButton("Restore Default Settings")
        reset_button.setObjectName("secondaryButton")
        reset_button.clicked.connect(self._restore_default_settings)
        actions.addWidget(save_button)
        actions.addWidget(reset_button)
        actions.addStretch(1)
        layout.addLayout(actions)

        self._refresh_exclusions_table()
        return page

    def _save_application_settings(self) -> None:
        try:
            application = ApplicationSettings(
                show_status_notifications=self._show_status_notifications_check.isChecked(),
                confirm_quarantine=self._confirm_quarantine_check.isChecked(),
                confirm_restore=self._confirm_restore_check.isChecked(),
                confirm_permanent_delete=self._confirm_delete_check.isChecked(),
            )
            scan = ScanSettings(
                skip_symlinks=self._skip_symlinks_check.isChecked(),
                verify_hashes=self._verify_hashes_check.isChecked(),
            )
            self._settings_manager.save_application_settings(application)
            self._settings_manager.save_scan_settings(scan)
            self._application_settings = application
            self._scan_settings = scan
            self.statusBar().showMessage("Settings saved.", 8000)
        except Exception as exc:
            QMessageBox.critical(self, "Settings Save Failed", str(exc))

    def _restore_default_settings(self) -> None:
        answer = QMessageBox.warning(
            self,
            "Restore Default Settings",
            "Restore default application settings and remove all configured exclusions?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            self._settings_manager.reset()
            self._application_settings = ApplicationSettings()
            self._scan_settings = ScanSettings()
            self._monitored_folder = ""
            self._configured_monitor_folder_label.setText("Configured folder: None")
            self._monitored_folder_label.setText("No folder selected")
            self._show_status_notifications_check.setChecked(True)
            self._confirm_quarantine_check.setChecked(True)
            self._confirm_restore_check.setChecked(True)
            self._confirm_delete_check.setChecked(True)
            self._skip_symlinks_check.setChecked(True)
            self._verify_hashes_check.setChecked(True)
            self._refresh_exclusions_table()
            self.statusBar().showMessage("Default settings restored.", 8000)
        except Exception as exc:
            QMessageBox.critical(self, "Settings Reset Failed", str(exc))

    def _add_file_exclusion(self) -> None:
        path, _filter = QFileDialog.getOpenFileName(self, "Select a file to exclude", str(Path.home()), "All files (*.*)")
        if not path:
            return
        try:
            self._settings_manager.add_file_exclusion(path)
            self._refresh_exclusions_table()
            self.statusBar().showMessage("File exclusion added.", 8000)
        except SettingsValidationError as exc:
            QMessageBox.warning(self, "Invalid File Exclusion", str(exc))
        except Exception as exc:
            QMessageBox.critical(self, "Exclusion Failed", str(exc))

    def _add_folder_exclusion(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Select a folder to exclude", str(Path.home()))
        if not path:
            return
        try:
            self._settings_manager.add_folder_exclusion(path)
            self._refresh_exclusions_table()
            self.statusBar().showMessage("Folder exclusion added.", 8000)
        except SettingsValidationError as exc:
            QMessageBox.warning(self, "Invalid Folder Exclusion", str(exc))
        except Exception as exc:
            QMessageBox.critical(self, "Exclusion Failed", str(exc))

    def _refresh_exclusions_table(self) -> None:
        try:
            entries = self._settings_manager.get_exclusions()
        except Exception as exc:
            QMessageBox.critical(self, "Exclusions Load Failed", str(exc))
            entries = []
        self._exclusions_table.setRowCount(0)
        for entry in entries:
            row = self._exclusions_table.rowCount()
            self._exclusions_table.insertRow(row)
            values = (str(entry.id), entry.kind, entry.path)
            for column, value in enumerate(values):
                self._exclusions_table.setItem(row, column, QTableWidgetItem(value))
        self._update_remove_exclusion_button()

    def _selected_exclusion_id(self) -> int | None:
        row = self._exclusions_table.currentRow()
        if row < 0:
            return None
        item = self._exclusions_table.item(row, 0)
        if item is None:
            return None
        try:
            return int(item.text())
        except ValueError:
            return None

    def _update_remove_exclusion_button(self) -> None:
        self._remove_exclusion_button.setEnabled(self._selected_exclusion_id() is not None)

    def _remove_selected_exclusion(self) -> None:
        exclusion_id = self._selected_exclusion_id()
        if exclusion_id is None:
            return
        try:
            self._settings_manager.remove_exclusion(exclusion_id)
            self._refresh_exclusions_table()
            self.statusBar().showMessage("Exclusion removed.", 8000)
        except Exception as exc:
            QMessageBox.critical(self, "Exclusion Removal Failed", str(exc))

    def _choose_configured_monitor_folder(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Choose Monitoring Folder", str(Path.home()))
        if not path:
            return
        try:
            normalized = self._settings_manager.set_monitored_folder(path)
            self._monitored_folder = normalized
            self._configured_monitor_folder_label.setText(f"Configured folder: {normalized}")
            self._monitored_folder_label.setText(normalized)
            self.statusBar().showMessage("Monitoring folder saved. Monitoring will remain stopped.", 8000)
        except SettingsValidationError as exc:
            QMessageBox.warning(self, "Invalid Monitoring Folder", str(exc))
        except Exception as exc:
            QMessageBox.critical(self, "Monitoring Folder Failed", str(exc))

    def _clear_configured_monitor_folder(self) -> None:
        try:
            self._settings_manager.clear_monitored_folder()
            self._monitored_folder = ""
            self._configured_monitor_folder_label.setText("Configured folder: None")
            self._monitored_folder_label.setText("No folder selected")
            self.statusBar().showMessage("Monitoring folder cleared. Monitoring remains stopped.", 8000)
        except Exception as exc:
            QMessageBox.critical(self, "Monitoring Folder Failed", str(exc))

    def _build_placeholder(self, title: str, description: str) -> QWidget:
        page = QWidget()
        page.setObjectName("content")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(34, 30, 34, 25)
        layout.setSpacing(18)

        heading = QLabel(title)
        heading.setObjectName("pageTitle")
        subtitle = QLabel(description)
        subtitle.setObjectName("pageSubtitle")
        layout.addWidget(heading)
        layout.addWidget(subtitle)

        card = QFrame()
        card.setObjectName("placeholderCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(25, 25, 25, 25)
        card_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        note = QLabel("This section is planned, but is not active yet.")
        note.setObjectName("sectionTitle")
        note.setAlignment(Qt.AlignmentFlag.AlignCenter)
        card_layout.addWidget(note)
        layout.addWidget(card, 1)
        return page

    def _show_status_message(self, message: str, timeout: int = 8000, security: bool = False) -> None:
        """Show optional status notifications while preserving security-critical messages."""
        if security or self._application_settings.show_status_notifications:
            self.statusBar().showMessage(message, timeout)

    @staticmethod
    def _muted_label(text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("muted")
        return label

    def _select_page(self, index: int) -> None:
        self._pages.setCurrentIndex(index)
        for button_index, button in enumerate(self._nav_buttons):
            button.setChecked(button_index == index)

    def _start_quick_scan(self) -> None:
        documents_folder = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DocumentsLocation)
        if not documents_folder:
            self.statusBar().showMessage("Could not find your Windows Documents folder.", 6000)
            return
        self._start_scan(documents_folder, "QUICK_SCAN")

    def _choose_custom_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Choose a folder to scan")
        if folder:
            self._start_scan(folder, "CUSTOM_SCAN")

    def _choose_file_to_scan(self) -> None:
        selected_path, _filter = QFileDialog.getOpenFileName(
            self,
            "Select a file to scan",
            str(Path.home()),
            "All files (*.*)",
        )
        if not selected_path:
            return
        self._set_selected_scan_file(Path(selected_path))

    def _set_selected_scan_file(self, file_path: Path) -> None:
        absolute_path = file_path.expanduser().absolute()
        self._last_file_scan_record = None
        self._file_quarantine_button.setEnabled(False)
        self._selected_scan_file = absolute_path
        self._selected_file_name_label.setText(absolute_path.name or str(absolute_path))
        self._selected_file_path_label.setText(f"Absolute path: {absolute_path}")

        try:
            if absolute_path.is_symlink():
                size_text = "Size: unavailable - symbolic links are skipped"
            elif absolute_path.is_dir():
                size_text = "Size: directory - select a file"
            else:
                size_bytes = absolute_path.stat().st_size
                size_text = f"Size: {self._format_file_size(size_bytes)} ({size_bytes:,} bytes)"
        except OSError as exc:
            size_text = f"Size: unavailable - {exc}"

        self._selected_file_size_label.setText(size_text)
        self._file_status_label.setText("Status: Ready")
        self._file_detection_label.setText("Detection name: —")
        self._file_hash_label.setText("SHA-256: —")
        self._file_error_label.setText("Error: —")
        self._file_scan_status_label.setText("Ready. Press Scan File to start.")
        self._file_scan_progress.setRange(0, 1)
        self._file_scan_progress.setValue(0)
        self._file_scan_progress.setFormat("Ready")
        self._scan_selected_file_button.setEnabled(True)

    @staticmethod
    def _format_file_size(size_bytes: int) -> str:
        if size_bytes < 1024:
            return f"{size_bytes} B"
        if size_bytes < 1024 * 1024:
            return f"{size_bytes / 1024:.1f} KB"
        if size_bytes < 1024 * 1024 * 1024:
            return f"{size_bytes / (1024 * 1024):.1f} MB"
        return f"{size_bytes / (1024 * 1024 * 1024):.1f} GB"

    def _start_selected_file_scan(self) -> None:
        if self._file_scan_worker is not None and self._file_scan_worker.isRunning():
            self.statusBar().showMessage("A File Scanner scan is already running.", 5000)
            return
        if self._selected_scan_file is None:
            self.statusBar().showMessage("Select a file before starting the scan.", 5000)
            return

        self._file_status_label.setText("Status: Scanning")
        self._file_detection_label.setText("Detection name: —")
        self._file_hash_label.setText("SHA-256: —")
        self._file_error_label.setText("Error: —")
        self._file_scan_status_label.setText(f"Scanning {self._selected_scan_file.name}…")
        self._file_scan_progress.setRange(0, 0)
        self._file_scan_progress.setFormat("Scanning")
        self._select_file_button.setEnabled(False)
        self._scan_selected_file_button.setEnabled(False)

        self._file_scan_worker = FileScanWorker(
            self._selected_scan_file,
            self,
            excluded_file_paths=self._settings_manager.get_file_exclusion_paths(),
            excluded_folder_paths=self._settings_manager.get_folder_exclusion_paths(),
        )
        self._file_scan_worker.completed.connect(self._handle_file_scan_complete)
        self._file_scan_worker.failed.connect(self._handle_file_scan_failure)
        self._file_scan_worker.finished.connect(self._release_file_scan_worker)
        self._file_scan_worker.start()

    def _handle_file_scan_complete(self, record: ScanRecord) -> None:
        self._file_status_label.setText(f"Status: {record.status.value}")
        self._file_detection_label.setText(f"Detection name: {record.detection_name or '—'}")
        self._file_hash_label.setText(f"SHA-256: {record.sha256 or '—'}")
        self._file_error_label.setText(f"Error: {record.error or '—'}")
        self._file_scan_status_label.setText("Scan completed.")
        self._file_scan_progress.setRange(0, 1)
        self._file_scan_progress.setValue(1)
        self._file_scan_progress.setFormat("Completed")
        self._select_file_button.setEnabled(True)
        self._scan_selected_file_button.setEnabled(self._selected_scan_file is not None)
        self._last_file_scan_record = record
        self._file_quarantine_button.setEnabled(record.status is ScanStatus.DETECTED)
        if record.status is not ScanStatus.EXCLUDED:
            self._record_scan_history(record, "FILE_SCANNER")
        self.statusBar().showMessage(
            f"File scan completed: {record.status.value}",
            10000,
        )

    def _handle_file_scan_failure(self, error: str) -> None:
        self._file_status_label.setText("Status: ERROR")
        self._file_detection_label.setText("Detection name: —")
        self._file_hash_label.setText("SHA-256: —")
        self._file_error_label.setText(f"Error: {error}")
        self._last_file_scan_record = None
        self._file_quarantine_button.setEnabled(False)
        self._file_scan_status_label.setText("Scan failed.")
        self._file_scan_progress.setRange(0, 1)
        self._file_scan_progress.setValue(1)
        self._file_scan_progress.setFormat("Failed")
        self._select_file_button.setEnabled(True)
        self._scan_selected_file_button.setEnabled(self._selected_scan_file is not None)
        self.statusBar().showMessage("File scan failed; no file was changed.", 8000)

    def _release_file_scan_worker(self) -> None:
        if self._file_scan_worker is not None:
            self._file_scan_worker.deleteLater()
        self._file_scan_worker = None
        self._close_when_workers_finish_if_ready()

    def _choose_monitor_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Choose a folder to monitor")
        if folder:
            self._set_monitored_folder(folder)

    def _set_monitored_folder(self, folder: str) -> None:
        try:
            self._monitored_folder = self._settings_manager.set_monitored_folder(folder)
        except SettingsValidationError:
            self.statusBar().showMessage("The configured monitoring folder is invalid or inaccessible.", 8000)
            return
        self._monitored_folder_label.setText(self._monitored_folder)

    def _start_monitoring(self) -> None:
        if self._monitor_worker is not None and not self._monitor_worker.isRunning():
            self._monitor_worker.deleteLater()
            self._monitor_worker = None
        if self._monitoring_active or (
            self._monitor_worker is not None and self._monitor_worker.isRunning()
        ):
            self.statusBar().showMessage("Folder monitoring is already starting or active.", 5000)
            return
        if not self._monitored_folder or not Path(self._monitored_folder).is_dir():
            self._choose_monitor_folder()
            if not self._monitored_folder or not Path(self._monitored_folder).is_dir():
                return

        folder = Path(self._monitored_folder)
        if not folder.exists() or not folder.is_dir():
            self.statusBar().showMessage("Choose an existing folder before starting monitoring.", 6000)
            return

        self._monitoring_state_label.setText("Starting…")
        self._start_monitor_button.setEnabled(False)
        self._choose_monitor_folder_button.setEnabled(False)
        file_exclusions = self._settings_manager.get_file_exclusion_paths()
        folder_exclusions = self._settings_manager.get_folder_exclusion_paths()
        self._monitor_worker = MonitorWorker(
            folder,
            self,
            excluded_file_paths=file_exclusions,
            excluded_folder_paths=folder_exclusions,
        )
        self._monitor_worker.started_monitoring.connect(self._handle_monitor_started)
        self._monitor_worker.result_found.connect(self._handle_monitor_result)
        self._monitor_worker.status_changed.connect(self._handle_monitor_status)
        self._monitor_worker.stopped_monitoring.connect(self._handle_monitor_stopped)
        self._monitor_worker.failed.connect(self._handle_monitor_failure)
        self._monitor_worker.finished.connect(self._release_monitor_worker)
        self._monitor_worker.start()

    def _stop_monitoring(self) -> None:
        worker = self._monitor_worker
        if worker is None or not worker.isRunning():
            self._set_monitoring_state(False)
            return
        self._stop_monitor_button.setEnabled(False)
        self._monitoring_state_label.setText("Stopping…")
        self._show_status_message("Stopping folder monitoring…")
        worker.request_stop()

    def _handle_monitor_started(self, folder: str) -> None:
        self._set_monitored_folder(folder)
        self._set_monitoring_state(True)
        self._show_status_message(f"Monitoring started for {folder}", 8000)

    def _handle_monitor_status(self, message: str) -> None:
        if not self._monitoring_active:
            return
        if message.startswith("Skipped excluded"):
            self._monitoring_state_label.setText(message)
        else:
            self._monitoring_state_label.setText("Active · waiting for file changes")

    def _handle_monitor_result(self, record: ScanRecord) -> None:
        if not self._monitoring_active:
            return
        if record.status is ScanStatus.ERROR:
            self._monitor_errors += 1
        else:
            self._monitor_scanned += 1
        if record.status is ScanStatus.DETECTED:
            self._monitor_threats += 1
        self._refresh_dashboard_statistics()
        self._append_scan_record(record, keep_recent=True)
        self._record_scan_history(record, "REAL_TIME_MONITORING")

        filename = Path(record.path).name
        if record.status is ScanStatus.DETECTED:
            event_text = f"Live detection: {filename} — {record.detection_name}"
        elif record.status is ScanStatus.ERROR:
            event_text = f"Monitoring scan error: {filename} — {record.error}"
        else:
            event_text = f"Live scan: {filename} — NO_KNOWN_MATCH"
        self._activity_summary_label.setText(event_text)
        self._activity_summary_label.show()
        self._show_status_message(event_text, 10000, security=(record.status is not ScanStatus.NO_KNOWN_MATCH))

    def _handle_monitor_stopped(self) -> None:
        self._set_monitoring_state(False)
        self._start_monitor_button.setEnabled(False)
        self._choose_monitor_folder_button.setEnabled(False)
        self._show_status_message("Folder monitoring stopped. No further file events will be scanned.", 8000)
        self._close_when_workers_finish_if_ready()

    def _handle_monitor_failure(self, error: str) -> None:
        self._set_monitoring_state(False)
        self._monitoring_state_label.setText("Could not start")
        self._monitoring_state_label.setToolTip(error)
        self._monitored_folder_label.setToolTip(error)
        self.statusBar().showMessage(f"Monitoring failed: {error}", 10000)

    def _set_monitoring_state(self, active: bool) -> None:
        self._monitoring_active = active
        self._monitor_status_pill.setText("●  MONITORING ON" if active else "●  MONITORING OFF")
        self._monitor_status_pill.setProperty("active", active)
        self._monitor_status_pill.style().unpolish(self._monitor_status_pill)
        self._monitor_status_pill.style().polish(self._monitor_status_pill)
        self._monitoring_state_label.setText("Active · watching folder" if active else "Stopped")
        self._protection_state.setText(
            "Real-time protection is active" if active else "Real-time protection is off"
        )
        self._protection_description.setText(
            f"Watching {self._monitored_folder}" if active else "Folder monitoring is stopped."
        )
        self._protection_icon.setText("✓" if active else "!")
        self._protection_icon.setStyleSheet(
            "background-color: #351414; border-radius: 12px; color: #EF4444;"
            if active
            else "background-color: #242424; border-radius: 12px; color: #737373;"
        )
        self._start_monitor_button.setEnabled(not active)
        self._stop_monitor_button.setEnabled(active)
        self._choose_monitor_folder_button.setEnabled(not active)

    def _release_monitor_worker(self) -> None:
        if self._monitor_worker is not None:
            self._monitor_worker.deleteLater()
        self._monitor_worker = None
        if not self._monitoring_active:
            self._start_monitor_button.setEnabled(True)
            self._choose_monitor_folder_button.setEnabled(True)
        self._close_when_workers_finish_if_ready()

    def _start_scan(self, folder: str, source: str = "QUICK_SCAN") -> None:
        if self._scan_worker is not None and self._scan_worker.isRunning():
            self.statusBar().showMessage("A scan is already running.", 5000)
            return

        self._active_scan_source = source
        self._current_scanned = 0
        self._current_threats = 0
        self._current_errors = 0
        self._scan_scanned = 0
        self._scan_threats = 0
        self._scan_errors = 0
        self._displayed_results = 0
        self._displayed_scan_records.clear()
        self._results_table.setRowCount(0)
        self._results_table.show()
        self._activity_empty_label.hide()
        self._refresh_dashboard_statistics()
        self._activity_summary_label.clear()
        self._activity_summary_label.hide()
        self._scan_progress.setRange(0, 0)
        self._scan_progress.show()
        self._scan_progress_label.setText(f"Scanning {folder} …")
        self.statusBar().showMessage("Scanning selected folder. Files are only checked; none are deleted or quarantined.")

        self._scan_worker = ScanWorker(
            Path(folder),
            self,
            excluded_file_paths=self._settings_manager.get_file_exclusion_paths(),
            excluded_folder_paths=self._settings_manager.get_folder_exclusion_paths(),
        )
        self._scan_worker.progress.connect(self._handle_scan_progress)
        self._scan_worker.completed.connect(self._handle_scan_complete)
        self._scan_worker.failed.connect(self._handle_scan_failure)
        self._scan_worker.finished.connect(self._release_scan_worker)
        self._scan_worker.start()

    def _handle_scan_progress(self, current: int, total: int, record: ScanRecord) -> None:
        if record.status is ScanStatus.ERROR:
            self._scan_errors += 1
        elif record.status is ScanStatus.EXCLUDED:
            self.statusBar().showMessage(f"Skipped excluded file: {record.path}", 8000)
        else:
            self._scan_scanned += 1
        if record.status is ScanStatus.DETECTED:
            self._scan_threats += 1

        self._refresh_dashboard_statistics()
        if total > 0:
            self._scan_progress.setRange(0, total)
            self._scan_progress.setValue(current)
            self._scan_progress_label.setText(
                f"Scanned {self._scan_scanned} · detected {self._scan_threats} · errors {self._scan_errors}"
            )
        self._append_scan_record(record)
        if record.status is not ScanStatus.EXCLUDED:
            self._record_scan_history(record, self._active_scan_source)

    def _append_scan_record(self, record: ScanRecord, keep_recent: bool = False) -> None:
        if self._displayed_results >= _MAX_DISPLAYED_RESULTS:
            if not keep_recent:
                return
            self._results_table.removeRow(0)
            remapped_records: dict[int, ScanRecord] = {}
            for old_row, old_record in self._displayed_scan_records.items():
                if old_row > 0:
                    remapped_records[old_row - 1] = old_record
            self._displayed_scan_records = remapped_records
            self._displayed_results -= 1
        row = self._results_table.rowCount()
        self._results_table.insertRow(row)
        result_text = record.status.value
        if record.detection_name:
            result_text += f" — {record.detection_name}"
        if record.error:
            result_text += f" — {record.error}"
        for column, value in enumerate((record.path, result_text, record.sha256)):
            self._results_table.setItem(row, column, QTableWidgetItem(value))
        self._displayed_scan_records[row] = record
        self._displayed_results += 1

    def _refresh_dashboard_statistics(self) -> None:
        """Render counters from actual manual-scan and live-monitor results."""
        self._current_scanned = self._scan_scanned + self._monitor_scanned
        self._current_threats = self._scan_threats + self._monitor_threats
        self._current_errors = self._scan_errors + self._monitor_errors
        self._files_scanned_value.setText(str(self._current_scanned))
        self._threats_detected_value.setText(str(self._current_threats))
        self._scan_errors_value.setText(str(self._current_errors))

    def _quarantine_last_file_scan(self) -> None:
        if self._last_file_scan_record is not None:
            self._request_quarantine(self._last_file_scan_record)

    def _update_dashboard_quarantine_button(self) -> None:
        row = self._results_table.currentRow()
        record = self._displayed_scan_records.get(row)
        self._dashboard_quarantine_button.setEnabled(
            record is not None and record.status is ScanStatus.DETECTED
        )

    def _quarantine_selected_dashboard_result(self) -> None:
        row = self._results_table.currentRow()
        record = self._displayed_scan_records.get(row)
        if record is not None:
            self._request_quarantine(record)

    def _request_quarantine(self, record: ScanRecord) -> None:
        if record.status is not ScanStatus.DETECTED:
            QMessageBox.information(self, "Quarantine", "Only DETECTED results may be quarantined.")
            return
        if self._application_settings.confirm_quarantine:
            answer = QMessageBox.question(
                self,
                "Confirm Quarantine",
                f"Move this detected file into quarantine?\n\n{record.path}\n\nThe original file will be removed after a verified quarantine copy is created.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        if self._quarantine_worker is not None and self._quarantine_worker.isRunning():
            QMessageBox.information(self, "Quarantine", "Another quarantine operation is already running.")
            return

        self._quarantine_worker = QuarantineWorker(
            "quarantine",
            self,
            record=record,
            manager=self._quarantine_manager,
        )
        self._quarantine_worker.completed.connect(self._handle_quarantine_completed)
        self._quarantine_worker.failed.connect(self._handle_quarantine_failed)
        self._quarantine_worker.finished.connect(self._release_quarantine_worker)
        self._quarantine_worker.start()

    def _refresh_quarantine_page(self) -> None:
        records = self._quarantine_manager.list_records()
        self._quarantine_table.setRowCount(0)
        for record in records:
            row = self._quarantine_table.rowCount()
            self._quarantine_table.insertRow(row)
            values = (
                record.id,
                record.original_filename,
                record.original_path,
                record.sha256,
                record.detection_name,
                record.quarantined_at,
                record.status,
                record.quarantined_path,
            )
            for column, value in enumerate(values):
                self._quarantine_table.setItem(row, column, QTableWidgetItem(value))
        self._update_quarantine_action_buttons()

    def _selected_quarantine_id(self) -> str | None:
        row = self._quarantine_table.currentRow()
        if row < 0:
            return None
        item = self._quarantine_table.item(row, 0)
        return item.text() if item is not None else None

    def _update_quarantine_action_buttons(self) -> None:
        record_id = self._selected_quarantine_id()
        active = False
        if record_id:
            record = self._quarantine_manager.store.get(record_id)
            active = record is not None and record.status == "QUARANTINED"
        self._quarantine_restore_button.setEnabled(active)
        self._quarantine_delete_button.setEnabled(active)

    def _restore_selected_quarantine(self) -> None:
        record_id = self._selected_quarantine_id()
        if not record_id:
            return
        if self._application_settings.confirm_restore:
            answer = QMessageBox.question(
                self,
                "Confirm Restore",
                "Restore this quarantined file to a safe non-overwriting location?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        self._start_quarantine_worker("restore", record_id=record_id)

    def _permanently_delete_selected_quarantine(self) -> None:
        record_id = self._selected_quarantine_id()
        if not record_id:
            return
        answer = QMessageBox.warning(
            self,
            "Permanently Delete",
            "Permanently delete the quarantined payload? This action cannot be undone.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._start_quarantine_worker("delete", record_id=record_id)

    def _start_quarantine_worker(self, action: str, record_id: str) -> None:
        if self._quarantine_worker is not None and self._quarantine_worker.isRunning():
            QMessageBox.information(self, "Quarantine", "Another quarantine operation is already running.")
            return
        self._quarantine_worker = QuarantineWorker(
            action,
            self,
            record_id=record_id,
            manager=self._quarantine_manager,
        )
        self._quarantine_worker.completed.connect(self._handle_quarantine_completed)
        self._quarantine_worker.failed.connect(self._handle_quarantine_failed)
        self._quarantine_worker.finished.connect(self._release_quarantine_worker)
        self._quarantine_worker.start()

    def _handle_quarantine_completed(self, _result: object) -> None:
        self._refresh_quarantine_page()
        self.statusBar().showMessage("Quarantine operation completed.", 10000)

    def _handle_quarantine_failed(self, error: str) -> None:
        QMessageBox.critical(self, "Quarantine Operation Failed", error)
        self.statusBar().showMessage("Quarantine operation failed; no unsafe action was confirmed.", 10000)

    def _release_quarantine_worker(self) -> None:
        if self._quarantine_worker is not None:
            self._quarantine_worker.deleteLater()
        self._quarantine_worker = None
        self._close_when_workers_finish_if_ready()

    def closeEvent(self, event: QCloseEvent) -> None:
        """Stop background workers before the window and Qt objects close."""
        if self._closing:
            super().closeEvent(event)
            return
        monitor_running = self._monitor_worker is not None and self._monitor_worker.isRunning()
        scan_running = self._scan_worker is not None and self._scan_worker.isRunning()
        file_scan_running = self._file_scan_worker is not None and self._file_scan_worker.isRunning()
        quarantine_running = self._quarantine_worker is not None and self._quarantine_worker.isRunning()
        if monitor_running or scan_running or file_scan_running or quarantine_running:
            self._closing = True
            self._close_when_workers_finish = True
            if monitor_running and self._monitor_worker is not None:
                self._monitor_worker.request_stop()
            self.statusBar().showMessage("Stopping background work before closing…")
            event.ignore()
            return
        super().closeEvent(event)

    def _handle_scan_complete(self, report: ScanReport) -> None:
        self._scan_scanned = report.files_scanned
        self._scan_threats = report.threats_detected
        self._scan_errors = report.errors
        self._refresh_dashboard_statistics()
        self._show_report_results(report)
        self._scan_progress.setRange(0, 100)
        self._scan_progress.setValue(100)
        self._scan_progress_label.setText(self._completion_message(report))
        summary = self._completion_message(report)
        if len(report.records) > _MAX_DISPLAYED_RESULTS:
            summary += f" Showing the first {_MAX_DISPLAYED_RESULTS} recent results."
        self._activity_summary_label.setText(summary)
        self._activity_summary_label.show()
        if not report.records:
            self._activity_empty_label.setText("Scan completed. No files were found in the selected folder.")
            self._activity_empty_label.show()
        self.statusBar().showMessage("Scan completed. Detected files were left untouched.", 10000)

    def _show_report_results(self, report: ScanReport) -> None:
        """Refresh the recent-activity rows from the final scanner report."""
        self._results_table.setRowCount(0)
        self._displayed_results = 0
        self._displayed_scan_records.clear()
        for record in report.records[:_MAX_DISPLAYED_RESULTS]:
            self._append_scan_record(record)
        self._results_table.setVisible(bool(report.records))
        self._activity_empty_label.setVisible(not report.records)
        if len(report.records) > _MAX_DISPLAYED_RESULTS:
            self._activity_empty_label.setText(
                f"Showing the first {_MAX_DISPLAYED_RESULTS} of {len(report.records)} scan results."
            )

    @staticmethod
    def _completion_message(report: ScanReport) -> str:
        return (
            f"Scan completed in {report.duration_seconds:.2f}s · "
            f"{report.files_scanned} files scanned · {report.threats_detected} threats detected · "
            f"{report.errors} errors. No known match does not guarantee a file is safe."
        )

    def _handle_scan_failure(self, error: str) -> None:
        self._scan_scanned = 0
        self._scan_threats = 0
        self._scan_errors = 1
        self._refresh_dashboard_statistics()
        self._scan_progress.setRange(0, 100)
        self._scan_progress.setValue(0)
        self._scan_progress_label.setText(f"Scan failed: {error}")
        self._activity_summary_label.setText(f"Scan failed: {error}")
        self._activity_summary_label.show()
        self.statusBar().showMessage("Scan failed; no files were changed.", 8000)

    def _release_scan_worker(self) -> None:
        if self._scan_worker is not None:
            self._scan_worker.deleteLater()
        self._scan_worker = None
        self._close_when_workers_finish_if_ready()

    def _close_when_workers_finish_if_ready(self) -> None:
        if not self._close_when_workers_finish:
            return
        if (
            self._monitor_worker is not None
            or self._scan_worker is not None
            or self._file_scan_worker is not None
            or self._quarantine_worker is not None
        ):
            return
        self._close_when_workers_finish = False
        QTimer.singleShot(0, self.close)