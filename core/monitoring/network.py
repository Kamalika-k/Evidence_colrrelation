from core.clock import utc_now
import psutil
from .base import BaseCollector


class NetworkCollector(BaseCollector):
    def __init__(self, case_id: str, poll_interval: int = 3):
        super().__init__(case_id)
        self.poll_interval = poll_interval
        self._seen_connections = set()

    def run(self):
        self._seen_connections.clear()
        needs_baseline = True
        while self._is_running:
            try:
                current_conns = set()
                raw_conns = psutil.net_connections(kind="inet")

                for conn in raw_conns:
                    if not conn.raddr:
                        continue

                    conn_tuple = (
                        conn.pid,
                        conn.family,
                        conn.type,
                        conn.laddr.ip,
                        conn.laddr.port,
                        conn.raddr.ip,
                        conn.raddr.port,
                    )
                    current_conns.add(conn_tuple)

                    if not needs_baseline and conn_tuple not in self._seen_connections:
                        # New outbound or established connection!
                        process_name = "Unavailable"
                        executable_path = "Unavailable"
                        user = "Unavailable"
                        pid = conn.pid if conn.pid else "Unavailable"

                        if conn.pid:
                            try:
                                p = psutil.Process(conn.pid)
                                process_name = p.name()
                                executable_path = (
                                    p.exe()
                                    if hasattr(p, "exe") and p.exe()
                                    else "Unavailable"
                                )
                                try:
                                    u = p.username()
                                    if "\\" in u:
                                        u = u.split("\\")[1]
                                    user = u
                                except Exception:
                                    pass
                            except (psutil.NoSuchProcess, psutil.AccessDenied):
                                pass

                        event = {
                            "timestamp": utc_now().isoformat() + "Z",
                            "source_type": "network",
                            "event_type": "connection",
                            "process": process_name,
                            "pid": pid,
                            "path": executable_path,
                            "user": user,
                            "ip": conn.raddr.ip,
                            "port": conn.raddr.port,
                            "source_ip": conn.laddr.ip,
                            "source_port": conn.laddr.port,
                            "socket_state": conn.status,
                            "transport": getattr(conn.type, "name", str(conn.type)),
                            "protocol": "TCP" if conn.type == 1 else "UDP",
                        }
                        self.event_captured.emit(event)

                self._seen_connections = current_conns
                needs_baseline = False
            except psutil.AccessDenied:
                # If psutil.net_connections itself fails, we could fallback to netstat, but for now we note it.
                self.warning.emit(
                    "NetworkCollector: AccessDenied when polling connections. PID mapping unavailable."
                )
                self.stopped.wait(self.poll_interval * 2)
            except Exception as e:
                self.warning.emit(f"NetworkCollector error: {e}")

            self.stopped.wait(self.poll_interval)
