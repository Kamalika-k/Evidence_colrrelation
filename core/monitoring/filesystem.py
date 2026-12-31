from core.clock import utc_now
import os
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from .base import BaseCollector


class ForensicFileEventHandler(FileSystemEventHandler):
    def __init__(self, callback, exclusions=None):
        super().__init__()
        self.callback = callback
        self.exclusions = exclusions or []

    def on_created(self, event):
        if not event.is_directory:
            self._emit("file_created", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._emit("file_modified", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            dest_path = getattr(event, "dest_path", "")
            if dest_path:
                self._emit("file_moved", dest_path, event.src_path)
            else:
                self._emit("file_moved", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._emit("file_deleted", event.src_path)

    def _emit(self, event_type, path, old_path=None):
        filename = os.path.basename(path)

        abs_path = os.path.abspath(path)
        for candidate in (abs_path, old_path):
            if candidate:
                value = os.path.normcase(os.path.abspath(candidate))
                for exclusion in self.exclusions:
                    root = os.path.normcase(exclusion)
                    if value == root or value.startswith(root + os.sep):
                        return
        # A filesystem notification does not identify the originating user.
        user = None
        parent_dir = os.path.dirname(abs_path)
        _, ext = os.path.splitext(filename)

        file_size = None
        if os.path.exists(abs_path):
            try:
                file_size = os.path.getsize(abs_path)
            except OSError:
                pass

        # File type classification logic
        ext_lower = ext.lower()
        file_type = "Unknown"
        if ext_lower in [".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1", ".msi"]:
            file_type = "Executable"
        elif ext_lower in [
            ".doc",
            ".docx",
            ".pdf",
            ".txt",
            ".csv",
            ".xlsx",
            ".xls",
            ".ppt",
            ".pptx",
        ]:
            file_type = "Document"
        elif ext_lower in [".zip", ".rar", ".7z", ".tar", ".gz"]:
            file_type = "Archive"
        elif ext_lower in [
            ".db",
            ".ldb",
            ".sqlite",
            ".sqlite3",
            ".db-wal",
            ".db-shm",
            ".log",
        ]:
            if ext_lower == ".log":
                file_type = "Log"
            else:
                file_type = "Database/Storage"
        elif ext_lower == ".tmp" or ext_lower == ".temp":
            file_type = "Temporary"
        elif ext_lower == ".lnk":
            file_type = "Shortcut"

        data = {
            "timestamp": utc_now().isoformat() + "Z",
            "source_type": "filesystem",
            "event_type": event_type,
            "file": filename,
            "path": abs_path,
            "parent_directory": parent_dir,
            "file_extension": ext_lower,
            "file_size": file_size,
            "file_type": file_type,
            "process": "unavailable",
            "user": user,
        }

        try:
            stat = os.stat(abs_path, follow_symlinks=False)
            data.update(modified_ns=stat.st_mtime_ns, file_identity=f"{stat.st_dev}:{stat.st_ino}")
        except OSError:
            data["stat_available"] = False
        if old_path:
            data.update(old_path=os.path.abspath(old_path), new_path=abs_path)
        self.callback(data)


class FilesystemCollector(BaseCollector):
    def __init__(self, case_id: str, monitored_dirs=None):
        super().__init__(case_id)
        self.observer = None
        self.monitored_dirs = monitored_dirs

        # Identify the actual runtime paths used by the application's infrastructure
        # to prevent a filesystem feedback loop.
        project_root = os.getcwd()

        db_path = os.path.join(project_root, "forensics.db")
        ocsi_path = os.path.join(project_root, "OCSI.db")
        evidence_dir = os.path.join(project_root, "data", "evidence")
        logs_dir = os.path.join(project_root, "logs")

        self.exclusions = [
            db_path,
            db_path + "-journal",
            os.path.join(project_root, "data"),
            db_path + "-wal",
            db_path + "-shm",
            ocsi_path,
            ocsi_path + "-wal",
            ocsi_path + "-shm",
            evidence_dir,
            logs_dir,
        ]

    def run(self):
        user_profile = os.path.expanduser("~")
        if not user_profile:
            print("FilesystemCollector: Could not determine USERPROFILE.")
            return

        if self.monitored_dirs is None:
            watch_dirs = [
                os.path.join(user_profile, "Downloads"),
                os.path.join(user_profile, "Desktop"),
                os.path.join(user_profile, "Documents"),
            ]
        else:
            watch_dirs = self.monitored_dirs

        self.observer = Observer()
        handler = ForensicFileEventHandler(
            self.event_captured.emit, exclusions=self.exclusions
        )

        for directory in watch_dirs:
            if os.path.exists(directory):
                self.observer.schedule(handler, directory, recursive=True)

        if not any(os.path.isdir(d) for d in watch_dirs):
            self.warning.emit(
                "No watch folder exists. Choose a folder and restart monitoring."
            )
            return
        try:
            self.observer.start()
        except OSError as error:
            self.warning.emit(str(error))
            return

        # Keep the QThread alive while monitoring
        while self._is_running:
            self.stopped.wait(1)

        self.observer.stop()
        self.observer.join()
