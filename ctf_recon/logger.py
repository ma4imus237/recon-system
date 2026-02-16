"""
Logging module for CTF Recon Automation

Dual-output logger: always writes to log file, optionally mirrors to Console.
Supports three log levels: quiet, info, debug.
"""

import time
from datetime import datetime
from pathlib import Path


class ReconLogger:
    """Dual-output logger: log file (always) + Console (level-dependent).

    Log levels:
        quiet  - Console: only errors/critical. File: everything.
        info   - Console: normal output (default). File: everything.
        debug  - Console: everything including stderr/durations. File: everything.
    """

    LEVELS = {"quiet": 0, "info": 1, "debug": 2}

    def __init__(self, log_file: Path, level: str = "info"):
        self.log_file = log_file
        self.level = level
        log_file.parent.mkdir(parents=True, exist_ok=True)
        self._file = open(log_file, "a")
        self._phase_timers: dict[str, float] = {}
        self._tool_timers: dict[str, float] = {}

        # Write session header
        self._file.write(f"\n{'=' * 60}\n")
        self._file.write(f"  Recon Session — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        self._file.write(f"  Log Level: {level}\n")
        self._file.write(f"{'=' * 60}\n\n")
        self._file.flush()

    @property
    def _level_num(self) -> int:
        return self.LEVELS.get(self.level, 1)

    def _ts(self) -> str:
        return datetime.now().strftime("%H:%M:%S")

    def _write(self, line: str):
        self._file.write(line + "\n")
        self._file.flush()

    # ------------------------------------------------------------------
    # Core log methods
    # ------------------------------------------------------------------

    def log(self, level: str, message: str, **kwargs):
        """Write to log file always. Console output depends on level."""
        self._write(f"[{self._ts()}] [{level.upper()}] {message}")
        if kwargs.get("stderr"):
            self._write(f"  STDERR: {kwargs['stderr']}")

    def info(self, message: str):
        self.log("info", message)

    def debug(self, message: str):
        self.log("debug", message)

    def warning(self, message: str):
        self.log("warning", message)

    def error(self, message: str):
        self.log("error", message)

    def finding(self, service: str, message: str):
        self._write(f"[{self._ts()}] [FINDING] [{service}] {message}")

    # ------------------------------------------------------------------
    # Command execution logging
    # ------------------------------------------------------------------

    def command(self, cmd: str, returncode: int, stdout_len: int, stderr: str, duration_s: float = 0.0):
        """Log command execution with full details."""
        self._write(f"[{self._ts()}] [CMD] {cmd}")
        dur_str = f"  ({duration_s:.1f}s)" if duration_s > 0 else ""
        self._write(
            f"[{self._ts()}] [CMD] RC={returncode} "
            f"stdout={stdout_len} bytes "
            f'stderr="{stderr[:200]}"{dur_str}'
        )
        if returncode != 0 and stderr:
            self._write(f"[{self._ts()}] [CMD_ERR] {stderr[:500]}")

    # ------------------------------------------------------------------
    # Phase / tool lifecycle
    # ------------------------------------------------------------------

    def phase_start(self, phase_name: str):
        """Log phase transition with banner."""
        self._phase_timers[phase_name] = time.monotonic()
        self._write(f"\n[{self._ts()}] [PHASE] === {phase_name} ===")

    def phase_end(self, phase_name: str):
        """Log phase completion with duration."""
        start = self._phase_timers.pop(phase_name, None)
        dur = f" ({time.monotonic() - start:.1f}s)" if start else ""
        self._write(f"[{self._ts()}] [PHASE] === {phase_name} complete ==={dur}\n")

    def tool_start(self, tool_name: str):
        """Log tool start with timestamp."""
        self._tool_timers[tool_name] = time.monotonic()
        self._write(f"[{self._ts()}] [TOOL] Starting {tool_name}")

    def tool_end(self, tool_name: str, success: bool, duration_s: float = 0.0):
        """Log tool completion with duration."""
        start = self._tool_timers.pop(tool_name, None)
        if duration_s == 0.0 and start:
            duration_s = time.monotonic() - start
        status = "OK" if success else "FAILED"
        self._write(f"[{self._ts()}] [TOOL] {tool_name} {status} ({duration_s:.1f}s)")

    def module_import_error(self, module_name: str, error: str):
        """Log module import failure (previously silently swallowed)."""
        self._write(f"[{self._ts()}] [IMPORT_ERR] Failed to import {module_name}: {error}")

    def parse_error(self, source: str, error: str):
        """Log parse errors (JSON, XML, etc.)."""
        self._write(f"[{self._ts()}] [PARSE_ERR] {source}: {error}")

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def close(self):
        """Flush and close the log file."""
        self._write(f"\n[{self._ts()}] [END] Session log closed")
        self._file.close()

    def __del__(self):
        try:
            if not self._file.closed:
                self._file.close()
        except Exception:
            pass
