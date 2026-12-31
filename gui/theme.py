STYLE = """
QMainWindow, QDialog { background: #f3f6fa; }
QLabel, QGroupBox, QStatusBar { color: #193047; }
QFrame#metric, QTabWidget::pane { background: white; border: 1px solid #d6e1eb; border-radius: 7px; }
QTabBar::tab { color: #465e74; background: #e5edf5; padding: 9px 13px; }
QTabBar::tab:selected { color: #075776; background: white; border-bottom: 3px solid #078598; }
QPushButton, QComboBox, QLineEdit { background: white; color: #173752; padding: 7px; border: 1px solid #c2d1df; border-radius: 5px; }
QPushButton:hover, QLineEdit:focus, QComboBox:focus { border: 1px solid #00879b; }
QPushButton:disabled { color: #78899a; background: #e0e7ef; }
QListWidget, QTreeWidget, QTableWidget, QTextEdit { color: #18344b; background: white; alternate-background-color: #eef5fa; border: 1px solid #d6e1eb; selection-background-color: #126981; selection-color: white; }
QListWidget::item, QTreeWidget::item { padding: 5px; }
QHeaderView::section { color: #355067; background: #e7eff6; padding: 6px; border: none; }
"""

STYLE += """
QMainWindow {background: #f4f7fa; font-family: 'Segoe UI';}
QFrame#rail {background: #10273d;}
QFrame#rail QLabel {color: #b7cede; padding: 5px;}
QFrame#rail QLabel#brand {color:white; font-size:19px; font-weight:700;}
QFrame#rail QLabel#caption {font-size:10px; font-weight:600; color:#8daabf; letter-spacing:1px;}
QPushButton {padding:9px 14px; font-size:13px; font-weight:500; border-radius:7px;}
QPushButton#nav, QPushButton#caseButton {text-align:left; color:#dae6f1; border:none; padding:11px 10px; background:transparent; font-size:14px;}
QPushButton#caseButton, QPushButton#nav:hover {background:#203e56;}
QPushButton#caseButton:hover {background:#30526a;}
QPushButton#nav:checked, QPushButton#monitor, QPushButton#primary {background:#05766f; color:white; border:none; font-weight:600;}
QPushButton#primary:hover, QPushButton#monitor:hover {background:#04605c;}
QPushButton#primary:disabled {background:#91a8b6;}
QPushButton#stop {color:white; background:#af423c; border:none;}
QLabel#heading {font-size:26px; font-weight:700; color:#122f45;}
QLabel#section {font-size:17px; font-weight:600;}
QLabel#hint {color:#50687c; font-size:13px;}
QLabel#empty {color:#526c7d; font-size:15px; background:white; border:1px dashed #bccfda; border-radius:10px;}
QListWidget, QTextEdit, QTreeWidget, QTableWidget {border-radius:9px; padding:5px; font-size:13px;}
QListWidget::item {padding:10px; border-bottom:1px solid #edf1f5;}
QListWidget::item:hover, QTreeWidget::item:hover {background:#e6f4f3; color:#163951;}
QListWidget::item:selected, QTreeWidget::item:selected {background:#d1efeb; color:#124c50;}
QMenu {background:white; color:#163951; padding:5px;}
QMenu::item {padding:8px 20px;}
QMenu::item:selected {background:#e6f4f3;}
"""

STYLE += """
QWidget {font-family:"Segoe UI"; font-size:13px;}
QTextEdit, QTextBrowser, QTableWidget, QTreeWidget, QLineEdit, QComboBox, QListWidget {color:#19354d; background:white; border:1px solid #dce5ed; border-radius:8px;}
QTextBrowser, QTextEdit {padding:12px;}
QLineEdit, QComboBox {padding:8px 12px; min-height:19px;}
QComboBox QAbstractItemView {background:white; color:#19354d; selection-background-color:#dcf0ed; selection-color:#123943;}

QPushButton#nav {padding:9px 10px; text-align:left;}
QPushButton#caseButton {padding:9px 10px;}
QPushButton#link {border:0; color:#086c69; background:transparent; padding:7px 9px; font-weight:600;}
QPushButton#link:hover {background:#def0ee;}
QPushButton#metric {background:white; border:1px solid #dae4ee; padding:0; border-radius:10px;}
QPushButton#metric:hover, QPushButton#metric:focus {background:#f7fffd; border:1px solid #57a99f;}
QPushButton#metric:pressed {background:#e6f6f3;}
QLabel#metricTitle {font-size:13px; color:#50657a; font-weight:500;}
QLabel#metricValue {font-size:25px; color:#122f45; font-weight:700;}
QListWidget#records {padding:0; border-radius:0; border:0;}
QListWidget#records::item {padding:0; border:0;}
QPushButton:focus, QLineEdit:focus, QComboBox:focus {border:1px solid #078479;}
QTabWidget::pane {border:1px solid #dce5ed; border-radius:6px;}
QTabBar::tab {background:transparent; padding:10px 16px; color:#50657a; font-weight:600; border-bottom:3px solid transparent;}
QTabBar::tab:selected {background:transparent; color:#07685f; border-bottom:3px solid #078479;}
QProgressBar {background:#dce9ef; border:0;}
QProgressBar::chunk {background:#078479;}
QScrollBar:vertical {width:11px; background:#f6f9fc; margin:0;}
QScrollBar::handle:vertical {background:#bfcede; min-height:32px; border-radius:4px;}
QScrollBar::handle:vertical:hover {background:#88a2b9;}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {height:0;}
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {background:transparent;}
"""
