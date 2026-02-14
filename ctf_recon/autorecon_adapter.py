"""
AutoRecon Adapter Module

Integrates AutoRecon as a scanning engine: launches as subprocess with
real-time output streaming, then parses results into the ReconSession.
"""

import os
import pty
import shutil
import subprocess
import threading
from pathlib import Path

from .config import Config
import re
import xml.etree.ElementTree as ET

from .utils import (
    Console,
    ReconSession,
    parse_nmap_xml,
    detect_os,
    detect_ad_environment,
    Finding,
    safe_write_file,
)


class AutoReconAdapter:
    """
    Adapter that runs AutoRecon as a subprocess and parses its output
    into the ctf_recon ReconSession structure.
    """

    def __init__(self, config: Config, session: ReconSession):
        self.config = config
        self.session = session
        self.target = config.target or session.target
        self.output_dir = session.output_dir
        self.timeout = config.autorecon_timeout
        self.max_scans = config.max_scans
        self.extra_args = config.autorecon_extra_args

    def run(self) -> ReconSession:
        """Orchestrate: launch AutoRecon -> wait -> parse -> return session."""
        Console.header(f"AutoRecon Scan: {self.target}")

        # Check if autorecon is available
        autorecon_path = shutil.which("autorecon")
        if not autorecon_path:
            Console.error("AutoRecon not found in PATH.")
            Console.warning("Install: pipx install autorecon")
            Console.warning("Falling back to ctf_recon InitialRecon.")
            return self.session

        # Launch and wait
        success = self._launch_autorecon()

        if not success:
            Console.warning("AutoRecon did not complete successfully.")
            Console.warning("Attempting to parse partial results...")

        # Find scan directory
        scan_dir = self._find_scan_dir()
        if scan_dir:
            Console.info(f"Parsing results from {scan_dir}")
            self._parse_results(scan_dir)
            self._copy_outputs_to_session(scan_dir)
        else:
            Console.warning("No AutoRecon scan directory found.")

        self.session.add_note("AutoRecon scan completed")
        self.session.save()
        return self.session

    def _find_scan_dir(self) -> Path | None:
        """Locate the AutoRecon scans directory."""
        # AutoRecon outputs to: <output>/autorecon/<target>/scans/
        # or: <output>/autorecon/scans/ depending on version
        candidates = [
            self.output_dir / "autorecon" / self.target / "scans",
            self.output_dir / "autorecon" / "scans",
        ]
        # Also check with underscored target name
        sanitized = self.target.replace(".", "_")
        candidates.append(self.output_dir / "autorecon" / sanitized / "scans")

        for candidate in candidates:
            if candidate.is_dir():
                return candidate

        # Fallback: search for any scans dir under autorecon/
        autorecon_dir = self.output_dir / "autorecon"
        if autorecon_dir.is_dir():
            for p in autorecon_dir.rglob("scans"):
                if p.is_dir():
                    return p

        return None

    def _launch_autorecon(self) -> bool:
        """Start AutoRecon as subprocess with real-time output streaming.

        AutoRecon internally calls ``termios.tcgetattr(sys.stdin)`` on
        startup, which raises an error when stdin is not a real TTY
        (e.g. when launched from a background process or pipe).

        We handle this properly by allocating a pseudo-TTY via
        ``pty.openpty()`` and passing the slave end as the subprocess
        stdin.  This gives AutoRecon a valid terminal file descriptor
        without any external tool wrappers.
        """
        ar_output = self.output_dir / "autorecon"
        ar_output.mkdir(parents=True, exist_ok=True)

        cmd = [
            "autorecon",
            self.target,
            "-o", str(ar_output),
            "--single-target",
            "--only-scans-dir",
        ]

        if self.max_scans:
            cmd.extend(["--max-scans", str(self.max_scans)])

        if self.extra_args:
            cmd.extend(self.extra_args.split())

        Console.info(f"Running: {' '.join(cmd)}")
        Console.info(f"Timeout: {self.timeout}s | Max concurrent scans: {self.max_scans}")
        self.session.add_note(f"AutoRecon started: {' '.join(cmd)}")

        # Allocate a pseudo-TTY so AutoRecon's termios calls succeed
        # even when our own stdin is not a terminal.
        master_fd, slave_fd = pty.openpty()

        try:
            process = subprocess.Popen(
                cmd,
                stdin=slave_fd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )

            # The slave fd is now owned by the child process; close our copy.
            os.close(slave_fd)
            slave_fd = -1

            # Stream output in real-time using threads
            stdout_lines: list[str] = []
            stderr_lines: list[str] = []

            def _read_stream(stream, buffer, prefix):
                for line in stream:
                    line = line.rstrip()
                    buffer.append(line)
                    if self.config.verbose:
                        print(f"  {prefix} {line}")
                    elif "[*]" in line or "[+]" in line or "Running" in line:
                        # Show progress lines even in non-verbose mode
                        Console.info(f"AutoRecon: {line.strip()}")

            stdout_thread = threading.Thread(
                target=_read_stream,
                args=(process.stdout, stdout_lines, "[AR]"),
                daemon=True,
            )
            stderr_thread = threading.Thread(
                target=_read_stream,
                args=(process.stderr, stderr_lines, "[AR!]"),
                daemon=True,
            )

            stdout_thread.start()
            stderr_thread.start()

            # Wait with timeout
            returncode = process.wait(timeout=self.timeout)

            stdout_thread.join(timeout=30)
            stderr_thread.join(timeout=30)

            # Save AutoRecon console output
            if stdout_lines:
                safe_write_file(
                    self.output_dir / "autorecon" / "autorecon_stdout.log",
                    "\n".join(stdout_lines),
                )
            if stderr_lines:
                safe_write_file(
                    self.output_dir / "autorecon" / "autorecon_stderr.log",
                    "\n".join(stderr_lines),
                )

            if returncode == 0:
                Console.success("AutoRecon completed successfully.")
                return True
            else:
                Console.warning(f"AutoRecon exited with code {returncode}")
                return False

        except subprocess.TimeoutExpired:
            Console.warning(f"AutoRecon timed out after {self.timeout}s — killing process.")
            process.kill()
            process.wait()
            self.session.add_note(f"AutoRecon timed out after {self.timeout}s")
            return False

        except FileNotFoundError:
            Console.error("AutoRecon binary not found.")
            return False

        except Exception as e:
            Console.error(f"AutoRecon failed: {e}")
            return False

        finally:
            # Clean up PTY file descriptors
            os.close(master_fd)
            if slave_fd != -1:
                os.close(slave_fd)

    def _parse_results(self, scan_dir: Path) -> None:
        """Parse all AutoRecon outputs into the session."""
        self._parse_nmap_xml(scan_dir)
        self._parse_patterns_log(scan_dir)
        self._parse_manual_commands(scan_dir)
        self._parse_commands_log(scan_dir)
        self._detect_os_and_ad()

    def _parse_nmap_xml(self, scan_dir: Path) -> None:
        """Parse nmap XML files for port/service information."""
        xml_dir = scan_dir / "xml"
        xml_files = [
            "_full_tcp_nmap.xml",
            "_quick_tcp_nmap.xml",
            "_top_100_udp_nmap.xml",
        ]

        # States that count as truly open (exclude "open|filtered" etc.)
        _OPEN_STATES = {"open"}

        parsed_count = 0
        for xml_name in xml_files:
            xml_path = xml_dir / xml_name if xml_dir.is_dir() else scan_dir / xml_name
            if not xml_path.exists():
                continue

            try:
                ports = parse_nmap_xml(xml_path)
                added = 0
                for port_info in ports:
                    if port_info.state in _OPEN_STATES:
                        self.session.add_port(port_info)
                        added += 1
                parsed_count += added
                Console.success(f"Parsed {added} open ports from {xml_name} ({len(ports)} total)")

                # Extract hostname from nmap XML <hostnames> element
                self._extract_hostname_from_xml(xml_path)
            except (ET.ParseError, OSError) as e:
                Console.warning(f"Failed to parse {xml_name}: {e}")

        # Also parse per-service nmap XMLs (tcp22/xml/, tcp80/xml/, etc.)
        for service_dir in sorted(scan_dir.iterdir()):
            if not service_dir.is_dir() or not service_dir.name.startswith("tcp"):
                continue
            svc_xml_dir = service_dir / "xml"
            if not svc_xml_dir.is_dir():
                continue
            for xml_file in svc_xml_dir.glob("*.xml"):
                try:
                    ports = parse_nmap_xml(xml_file)
                    for port_info in ports:
                        if port_info.state in _OPEN_STATES:
                            self.session.add_port(port_info)
                except (ET.ParseError, OSError):
                    pass

        if parsed_count > 0:
            Console.success(f"Total open ports loaded: {len(self.session.ports)}")
        else:
            Console.warning("No nmap XML files found to parse.")

    def _extract_hostname_from_xml(self, xml_path: Path) -> None:
        """Extract hostname from nmap XML <hostnames> element."""
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
            for host in root.findall(".//host"):
                for hostname_elem in host.findall(".//hostnames/hostname"):
                    name = hostname_elem.get("name", "")
                    htype = hostname_elem.get("type", "")
                    if name:
                        if not self.session.hostname:
                            self.session.hostname = name
                            Console.info(f"Hostname from nmap XML: {name}")
                        # Extract domain from FQDN (e.g. siteisup.htb -> htb)
                        if not self.session.domain and "." in name:
                            parts = name.split(".")
                            self.session.domain = ".".join(parts[1:]) if len(parts) > 2 else parts[-1]
                            Console.info(f"Domain from nmap XML: {self.session.domain}")
        except (ET.ParseError, OSError):
            pass

    def _parse_patterns_log(self, scan_dir: Path) -> None:
        """Parse _patterns.log for pattern matches (CVEs, vulnerabilities)."""
        patterns_file = scan_dir / "_patterns.log"
        if not patterns_file.exists():
            return

        try:
            content = patterns_file.read_text(errors="replace")
        except (OSError, IOError):
            return

        findings_added = 0
        for line in content.splitlines():
            line = line.strip()
            if not line:
                continue

            # Determine severity based on keywords
            line_lower = line.lower()
            data: dict = {}
            if "vulnerable" in line_lower or "vuln" in line_lower:
                severity = "critical"
            elif "cve-" in line_lower:
                severity = "high"
                cve_match = re.search(r"(CVE-\d{4}-\d+)", line, re.IGNORECASE)
                if cve_match:
                    data["cve"] = cve_match.group(1).upper()
            elif "anonymous" in line_lower or "anon" in line_lower:
                severity = "medium"
            elif "version" in line_lower or "server" in line_lower:
                severity = "info"
                # Extract server info as structured data
                server_match = re.search(r"Server:\s*(.+)", line, re.IGNORECASE)
                if server_match:
                    data["server"] = server_match.group(1).strip()
            else:
                severity = "low"

            finding = Finding(
                category="autorecon-pattern",
                title=line[:120],
                description=f"Pattern match from AutoRecon: {line}",
                severity=severity,
                data=data,
            )
            self.session.add_finding(finding)
            findings_added += 1

        if findings_added:
            Console.success(f"Extracted {findings_added} pattern findings from _patterns.log")

    def _parse_manual_commands(self, scan_dir: Path) -> None:
        """Parse _manual_commands.txt for suggested next steps."""
        manual_file = scan_dir / "_manual_commands.txt"
        if not manual_file.exists():
            return

        try:
            content = manual_file.read_text(errors="replace")
        except (OSError, IOError):
            return

        steps_added = 0
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            # Avoid duplicates
            if line not in self.session.next_steps:
                self.session.next_steps.append(line)
                steps_added += 1

        if steps_added:
            Console.info(f"Added {steps_added} manual commands as next steps")

    def _parse_commands_log(self, scan_dir: Path) -> None:
        """Parse _commands.log for timeline notes."""
        commands_file = scan_dir / "_commands.log"
        if not commands_file.exists():
            return

        try:
            content = commands_file.read_text(errors="replace")
        except (OSError, IOError):
            return

        # Extract key events from commands log
        for line in content.splitlines():
            line = line.strip()
            if not line:
                continue
            # Only log completion/error lines, not every command
            if "complete" in line.lower() or "error" in line.lower() or "finished" in line.lower():
                self.session.add_note(f"AutoRecon: {line[:200]}")

    def _detect_os_and_ad(self) -> None:
        """Run OS and AD detection on parsed ports."""
        if self.session.ports:
            detected_os = detect_os(self.session.ports)
            if detected_os != "unknown":
                self.session.os_type = detected_os
                Console.info(f"OS detected: {detected_os}")

            is_ad = detect_ad_environment(self.session.ports)
            if is_ad:
                self.session.is_ad = True
                Console.info("Active Directory environment detected")

    def _copy_outputs_to_session(self, scan_dir: Path) -> None:
        """
        Symlink AutoRecon scan outputs into the session directory structure
        so ReportGenerator can find them.
        """
        # The autorecon/ dir is already under session output_dir,
        # just ensure the _scan_dirs in report_gen includes "autorecon"
        # No file copying needed — we add "autorecon" to report scan dirs.
        pass
