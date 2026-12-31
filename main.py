import sys
import os

# Add the project root to python path so 'core' can be imported easily
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from PySide6.QtWidgets import QApplication
from gui.main_window import MainWindow

if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    app = QApplication(sys.argv)
    app.setStyle("Fusion")

    if "--demo-review" in sys.argv:
        from core.database import Case, SessionLocal, init_db
        init_db()
        with SessionLocal() as db:
            demo = db.query(Case).filter_by(name="Demo - Workstation review").first()
            if not demo:
                sys.exit("Demo case unavailable")
            window = MainWindow(demo.id)
        window.navigate(2)
        window.incident_view.expandToDepth(0)
    else:
        window = MainWindow()
    window.show()

    sys.exit(app.exec())
