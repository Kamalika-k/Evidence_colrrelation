"""Windows mounted removable volumes. Drive type alone cannot establish USB bus identity."""

from datetime import datetime, timezone
import os
import psutil
from .base import BaseCollector


def volume_id(drive):
    from ctypes import create_unicode_buffer, windll
    name = create_unicode_buffer(128)
    if windll.kernel32.GetVolumeNameForVolumeMountPointW(drive, name, len(name)):
        return name.value
    return drive


def changes(previous, current):
    for drive in sorted(previous.keys() | current.keys()):
        if previous.get(drive) == current.get(drive):
            continue
        if drive in previous:
            yield drive, previous[drive], "volume_removed"
        if drive in current:
            yield drive, current[drive], "volume_mounted"


def volumes():
    return {
        part.mountpoint: volume_id(part.mountpoint)
        for part in psutil.disk_partitions(all=True)
        if "removable" in part.opts.lower()
    }


class RemovableCollector(BaseCollector):
    def run(self):
        if os.name != "nt":
            return
        previous = None
        while self._is_running:
            try:
                current = volumes()
                if previous is not None:
                    for drive in current.keys() & previous.keys():
                        if current[drive] == drive:
                            current[drive] = previous[drive]
                        elif previous[drive] == drive:
                            previous[drive] = current[drive]
                    for drive, identity, action in changes(previous, current):
                        self.event_captured.emit(
                            dict(
                                timestamp=datetime.now(timezone.utc).isoformat(),
                                source_type="usb",
                                event_type=action,
                                drive_letter=drive,
                                device_id=identity,
                                detection="removable volume polling",
                            )
                        )
                previous = current
            except (OSError, psutil.Error) as error:
                self.warning.emit(str(error))
            self.stopped.wait(0.75)
