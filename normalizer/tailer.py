import glob
import os
import threading
import time
from typing import Callable

SKIP_FILES = {"log.samba", "log.wb-LAB", "log.winbindd", "log.winbindd-idmap"}


class SambaLogTailer:
    def __init__(self, log_dir: str, callback: Callable[[str, str], None]):
        self.log_dir = log_dir
        self.callback = callback
        self._positions: dict[str, int] = {}
        self._running = False
        self._thread: threading.Thread | None = None

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False

    def _run(self):
        while self._running:
            self._poll()
            time.sleep(1)

    def _poll(self):
        pattern = os.path.join(self.log_dir, "log.*")
        for filepath in glob.glob(pattern):
            if os.path.basename(filepath) in SKIP_FILES:
                continue
            try:
                self._tail_file(filepath)
            except OSError:
                pass

    def _tail_file(self, filepath: str):
        pos = self._positions.get(filepath, 0)
        size = os.path.getsize(filepath)

        if size < pos:
            pos = 0

        if size == pos:
            return

        with open(filepath, errors="replace") as f:
            f.seek(pos)
            for line in f:
                self.callback(line, os.path.basename(filepath))
            self._positions[filepath] = f.tell()
