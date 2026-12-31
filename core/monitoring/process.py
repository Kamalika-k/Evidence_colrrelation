from core.clock import utc_now
import psutil
from .base import BaseCollector


class ProcessCollector(BaseCollector):
    def __init__(self, case_id: str, poll_interval: int = 2):
        super().__init__(case_id)
        self.poll_interval = poll_interval
        self._seen_pids = set()

    def run(self):
        self._seen_pids.clear()
        # Capture baseline to avoid emitting events for already running processes
        def snapshot():
            return {p.info["pid"]: (p.info["create_time"], p.info["name"])
                    for p in psutil.process_iter(["pid", "create_time", "name"])}
        previous = snapshot()
        self._seen_pids = set(previous)

        while self._is_running:
            try:
                current = snapshot()
                current_pids = set(current)
                reused = {pid for pid in current_pids & self._seen_pids
                          if previous[pid][0] and current[pid][0] and
                          previous[pid][0] != current[pid][0]}
                new_pids = (current_pids - self._seen_pids) | reused
                terminated_pids = (self._seen_pids - current_pids) | reused

                # Handle terminated processes
                for pid in terminated_pids:
                    if not self._is_running:
                        break
                    event = {
                        "timestamp": utc_now().isoformat() + "Z",
                        "source_type": "process",
                        "event_type": "process_terminated",
                        "pid": pid,
                        "process": previous[pid][1] or "Unavailable",
                        "parent_process": "Unavailable",
                        "parent_pid": "Unavailable",
                        "user": "Unavailable",
                        "path": "Unavailable",
                        "cmdline": "Unavailable",
                        "create_time": "Unavailable",
                        "sha256": "Unavailable",
                    }
                    self.event_captured.emit(event)

                for pid in new_pids:
                    if not self._is_running:
                        break
                    try:
                        p = psutil.Process(pid)

                        # Extract username safely
                        try:
                            user = p.username()
                            if "\\" in user:
                                user = user.split("\\")[1]
                        except psutil.AccessDenied:
                            user = "Unavailable"

                        # Extract parent process
                        try:
                            parent = p.parent()
                            parent_name = parent.name() if parent else "Unavailable"
                            parent_pid = parent.pid if parent else "Unavailable"
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            parent_name = "Unavailable"
                            parent_pid = "Unavailable"

                        try:
                            cmdline = p.cmdline()
                            if not cmdline:
                                cmdline = "Unavailable"
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            cmdline = "Unavailable"

                        try:
                            create_time = p.create_time()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            create_time = "Unavailable"

                        exe_path = (
                            p.exe() if hasattr(p, "exe") and p.exe() else "Unavailable"
                        )

                        sha256_hash = "Unavailable"
                        if exe_path and exe_path != "Unavailable":
                            try:
                                import hashlib

                                h = hashlib.sha256()
                                with open(exe_path, "rb") as f:
                                    for byte_block in iter(lambda: f.read(8192), b""):
                                        h.update(byte_block)
                                sha256_hash = h.hexdigest()
                            except Exception:
                                sha256_hash = "Unavailable"

                        event = {
                            "timestamp": utc_now().isoformat() + "Z",
                            "source_type": "process",
                            "event_type": "process_started",
                            "pid": pid,
                            "process": p.name(),
                            "parent_process": parent_name,
                            "parent_pid": parent_pid,
                            "user": user,
                            "path": exe_path,
                            "cmdline": cmdline,
                            "create_time": create_time,
                            "sha256": sha256_hash,
                        }

                        # Only emit if it's not a generic inaccessible system process
                        if event["process"]:
                            self.event_captured.emit(event)

                    except (
                        psutil.NoSuchProcess,
                        psutil.AccessDenied,
                        psutil.ZombieProcess,
                    ):
                        pass

                previous = current
                self._seen_pids = current_pids

            except Exception as e:
                self.warning.emit(f"ProcessCollector error: {e}")

            # Wait for next poll cycle
            self.stopped.wait(self.poll_interval)
