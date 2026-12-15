"""Incremental, read-only systemd journal collector."""
import subprocess

class JournalCollector:
    def __init__(self, _path="system", process_existing=False):
        self.cursor = None
        self.process_existing = process_existing
        self.initialized = False

    def _run(self, *args):
        result = subprocess.run(
            ["journalctl", "--no-pager", "--quiet", "-o", "short", *args],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if result.returncode:
            raise RuntimeError(result.stderr.strip() or "journalctl failed")
        return result.stdout.splitlines()

    def poll(self):
        if not self.initialized:
            args = ("--show-cursor",) if self.process_existing else ("-n", "0", "--show-cursor")
            lines = self._run(*args)
            self.initialized = True
        elif self.cursor:
            lines = self._run("--after-cursor", self.cursor, "--show-cursor")
        else:
            lines = self._run("-n", "0", "--show-cursor")
        events = []
        for line in lines:
            if line.startswith("-- cursor:"):
                self.cursor = line.split(":", 1)[1].strip()
            elif line.strip():
                events.append(line)
        return events
