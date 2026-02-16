"""
Utility functions for CTF Recon Automation

Provides console output, session management, and tool wrappers.
"""

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field, fields
from datetime import datetime
from pathlib import Path
from typing import Optional

# Sentinel return code for timed-out commands (distinct from generic -1 errors)
TIMEOUT_RC = -2

# Global logger instance — set via set_logger() at session start
_logger = None


def set_logger(logger):
    """Set the global ReconLogger instance for Console + run_command integration."""
    global _logger
    _logger = logger


def get_logger():
    """Get the current global logger (may be None)."""
    return _logger


class Colors:
    """ANSI color codes for terminal output."""
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"

    # Colors
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"


class Console:
    """Colored console output for recon results."""

    @staticmethod
    def banner():
        """Print the tool banner."""
        banner_text = f"""
{Colors.CYAN}{Colors.BOLD}
   ____ _____ _____   ____
  / ___|_   _|  ___| |  _ \\ ___  ___ ___  _ __
 | |     | | | |_    | |_) / _ \\/ __/ _ \\| '_ \\
 | |___  | | |  _|   |  _ <  __/ (_| (_) | | | |
  \\____| |_| |_|     |_| \\_\\___|\\___\\___/|_| |_|

{Colors.RESET}{Colors.DIM}  Semi-Automated CTF Reconnaissance Toolkit
  For Kali Linux 2025
{Colors.RESET}
"""
        print(banner_text)

    @staticmethod
    def info(message: str, prefix: str = "*"):
        """Print info message."""
        print(f"{Colors.BLUE}[{prefix}]{Colors.RESET} {message}")
        if _logger:
            _logger.info(message)

    @staticmethod
    def success(message: str, prefix: str = "+"):
        """Print success message."""
        print(f"{Colors.GREEN}[{prefix}]{Colors.RESET} {message}")
        if _logger:
            _logger.log("success", message)

    @staticmethod
    def warning(message: str, prefix: str = "!"):
        """Print warning message."""
        print(f"{Colors.YELLOW}[{prefix}]{Colors.RESET} {message}")
        if _logger:
            _logger.warning(message)

    @staticmethod
    def error(message: str, prefix: str = "-"):
        """Print error message."""
        print(f"{Colors.RED}[{prefix}]{Colors.RESET} {message}")
        if _logger:
            _logger.error(message)

    @staticmethod
    def question(message: str, prefix: str = "?"):
        """Print question/prompt."""
        print(f"{Colors.MAGENTA}[{prefix}]{Colors.RESET} {message}")

    @staticmethod
    def finding(service: str, message: str):
        """Print a finding for a specific service."""
        print(f"{Colors.CYAN}[{service}]{Colors.RESET} {message}")
        if _logger:
            _logger.finding(service, message)

    @staticmethod
    def header(title: str):
        """Print a section header."""
        line = "=" * 60
        print(f"\n{Colors.BOLD}{Colors.CYAN}{line}")
        print(f"  {title}")
        print(f"{line}{Colors.RESET}\n")
        if _logger:
            _logger.phase_start(title)

    @staticmethod
    def subheader(title: str):
        """Print a subsection header."""
        print(f"\n{Colors.BOLD}{Colors.WHITE}--- {title} ---{Colors.RESET}\n")

    @staticmethod
    def table(headers: list[str], rows: list[list[str]]):
        """Print a simple table."""
        # Calculate column widths
        widths = [len(h) for h in headers]
        for row in rows:
            for i, cell in enumerate(row):
                if i < len(widths):
                    widths[i] = max(widths[i], len(str(cell)))

        # Print header
        header_line = " | ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
        separator = "-+-".join("-" * w for w in widths)
        print(f"  {header_line}")
        print(f"  {separator}")

        # Print rows
        for row in rows:
            row_line = " | ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row))
            print(f"  {row_line}")

    @staticmethod
    def prompt(message: str, default: str = "") -> str:
        """Interactive prompt for user input."""
        if default:
            prompt_text = f"{Colors.MAGENTA}[>]{Colors.RESET} {message} [{default}]: "
        else:
            prompt_text = f"{Colors.MAGENTA}[>]{Colors.RESET} {message}: "
        response = input(prompt_text).strip()
        return response if response else default

    @staticmethod
    def confirm(message: str, default: bool = True) -> bool:
        """Yes/No confirmation prompt."""
        default_str = "Y/n" if default else "y/N"
        response = input(f"{Colors.MAGENTA}[?]{Colors.RESET} {message} [{default_str}]: ").strip().lower()
        if not response:
            return default
        return response in ("y", "yes", "j", "ja")

    @staticmethod
    def menu(title: str, options: list[str]) -> int:
        """Display a numbered menu and get selection."""
        Console.question(title)
        for i, option in enumerate(options, 1):
            print(f"    [{i}] {option}")
        while True:
            try:
                choice = int(Console.prompt("Select option"))
                if 1 <= choice <= len(options):
                    return choice - 1
                Console.error("Invalid selection")
            except ValueError:
                Console.error("Please enter a number")


@dataclass
class PortInfo:
    """Information about a discovered port."""
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = "unknown"
    version: str = ""
    product: str = ""
    extra_info: str = ""

    def __str__(self):
        version_str = f" ({self.version})" if self.version else ""
        return f"{self.port}/{self.protocol} - {self.service}{version_str}"


@dataclass
class Credential:
    """Discovered or provided credential."""
    username: str
    password: str = ""
    hash: str = ""
    domain: str = ""
    source: str = ""  # Where it was found
    valid: bool = False  # Confirmed working

    def __str__(self):
        if self.domain:
            return f"{self.domain}\\{self.username}"
        return self.username


@dataclass
class Finding:
    """A security finding or interesting discovery."""
    category: str  # e.g., "ftp", "smb", "web"
    title: str
    description: str
    severity: str = "info"  # info, low, medium, high, critical
    data: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "data": self.data,
        }


@dataclass
class ReconSession:
    """Session management for a recon engagement."""

    target: str
    output_dir: Path
    timestamp: datetime = field(default_factory=datetime.now)

    # Discovered information
    os_type: str = "unknown"  # linux, windows, unknown
    is_ad: bool = False  # Active Directory environment
    hostname: str = ""
    domain: str = ""

    # Results
    ports: list[PortInfo] = field(default_factory=list)
    credentials: list[Credential] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    # Suggested next steps
    next_steps: list[str] = field(default_factory=list)

    def __post_init__(self):
        self._lock = threading.Lock()

    def add_port(self, port_info: PortInfo):
        """Add a discovered port (dedup on port+protocol)."""
        with self._lock:
            if any(p.port == port_info.port and p.protocol == port_info.protocol for p in self.ports):
                return
            self.ports.append(port_info)

    def add_credential(self, cred: Credential):
        """Add a discovered credential (dedup on username+password+domain)."""
        with self._lock:
            if any(c.username == cred.username and c.password == cred.password
                   and c.domain == cred.domain for c in self.credentials):
                return
            self.credentials.append(cred)
            Console.success(f"Credential found: {cred}")

    def add_finding(self, finding: Finding):
        """Add a security finding (dedup on category+title)."""
        with self._lock:
            if any(f.category == finding.category and f.title == finding.title for f in self.findings):
                return
            self.findings.append(finding)
            severity_colors = {
                "info": Colors.BLUE,
                "low": Colors.GREEN,
                "medium": Colors.YELLOW,
                "high": Colors.RED,
                "critical": Colors.RED + Colors.BOLD,
            }
            color = severity_colors.get(finding.severity, Colors.WHITE)
            print(f"{color}[{finding.severity.upper()}]{Colors.RESET} {finding.title}")

    def add_note(self, note: str):
        """Add a manual note."""
        self.notes.append(f"[{datetime.now().strftime('%H:%M:%S')}] {note}")

    def get_open_ports(self) -> list[int]:
        """Get list of open port numbers."""
        return [p.port for p in self.ports if p.state == "open"]

    def has_service(self, service: str) -> bool:
        """Check if a service is present."""
        service_lower = service.lower()
        return any(service_lower in p.service.lower() for p in self.ports)

    def has_port(self, port: int) -> bool:
        """Check if a specific port is open."""
        return port in self.get_open_ports()

    def save(self):
        """Save session to JSON file atomically (write to temp, then rename)."""
        session_file = self.output_dir / "session.json"
        # Backup existing session before overwrite
        backup_file = self.output_dir / "session.json.bak"
        if session_file.exists():
            try:
                shutil.copy2(session_file, backup_file)
            except OSError:
                pass  # Best-effort backup
        data = {
            "version": 1,
            "target": self.target,
            "timestamp": self.timestamp.isoformat(),
            "os_type": self.os_type,
            "is_ad": self.is_ad,
            "hostname": self.hostname,
            "domain": self.domain,
            "ports": [
                {
                    "port": p.port,
                    "protocol": p.protocol,
                    "state": p.state,
                    "service": p.service,
                    "version": p.version,
                    "product": p.product,
                }
                for p in self.ports
            ],
            "credentials": [
                {
                    "username": c.username,
                    "password": c.password,
                    "hash": c.hash,
                    "domain": c.domain,
                    "source": c.source,
                    "valid": c.valid,
                }
                for c in self.credentials
            ],
            "findings": [f.to_dict() for f in self.findings],
            "notes": self.notes,
            "next_steps": self.next_steps,
        }
        try:
            self.output_dir.mkdir(parents=True, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(
                dir=self.output_dir, suffix=".tmp", prefix="session_"
            )
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, indent=2)
            os.replace(tmp_path, session_file)
            Console.info(f"Session saved to {session_file}")
        except (OSError, IOError) as e:
            Console.error(f"Failed to save session: {e}")

    @classmethod
    def load(cls, session_file: Path) -> "ReconSession":
        """Load session from JSON file, filtering unknown keys for resilience."""
        try:
            with open(session_file) as f:
                data = json.load(f)
        except json.JSONDecodeError as e:
            raise ValueError(f"Corrupt session file {session_file}: {e}") from e

        # Validate required fields
        if not data.get("target"):
            raise ValueError(f"Session file {session_file} missing required field 'target'")
        if not data.get("timestamp"):
            raise ValueError(f"Session file {session_file} missing required field 'timestamp'")

        # Version compatibility
        file_version = data.get("version", 0)
        if file_version > 1:
            Console.warning(f"Session file version {file_version} is newer than expected; some fields may be ignored")

        session = cls(
            target=data["target"],
            output_dir=session_file.parent,
            timestamp=datetime.fromisoformat(data["timestamp"]),
            os_type=data.get("os_type", "unknown"),
            is_ad=data.get("is_ad", False),
            hostname=data.get("hostname", ""),
            domain=data.get("domain", ""),
        )

        # Restore ports — filter to valid PortInfo fields
        port_fields = {f.name for f in fields(PortInfo)}
        for p in data.get("ports", []):
            filtered = {k: v for k, v in p.items() if k in port_fields}
            session.ports.append(PortInfo(**filtered))

        # Restore credentials — filter to valid Credential fields
        cred_fields = {f.name for f in fields(Credential)}
        for c in data.get("credentials", []):
            filtered = {k: v for k, v in c.items() if k in cred_fields}
            session.credentials.append(Credential(**filtered))

        # Restore findings — filter to valid Finding fields
        finding_fields = {f.name for f in fields(Finding)}
        for fd in data.get("findings", []):
            filtered = {k: v for k, v in fd.items() if k in finding_fields}
            session.findings.append(Finding(**filtered))

        session.notes = data.get("notes", [])
        session.next_steps = data.get("next_steps", [])

        return session

    def print_summary(self):
        """Print session summary."""
        Console.header(f"Recon Summary: {self.target}")

        # OS and basic info
        Console.info(f"OS Type: {self.os_type}")
        if self.hostname:
            Console.info(f"Hostname: {self.hostname}")
        if self.domain:
            Console.info(f"Domain: {self.domain}")
        if self.is_ad:
            Console.warning("Active Directory environment detected")

        # Open ports
        Console.subheader("Open Ports")
        if self.ports:
            headers = ["Port", "Service", "Version"]
            rows = [[str(p.port), p.service, p.version or "-"] for p in self.ports]
            Console.table(headers, rows)
        else:
            Console.info("No ports discovered yet")

        # Credentials
        if self.credentials:
            Console.subheader("Credentials Found")
            for cred in self.credentials:
                status = "valid" if cred.valid else "unverified"
                Console.finding("CRED", f"{cred} ({status}) - Source: {cred.source}")

        # High-severity findings
        high_findings = [f for f in self.findings if f.severity in ("high", "critical")]
        if high_findings:
            Console.subheader("Critical Findings")
            for finding in high_findings:
                Console.warning(f"{finding.title}: {finding.description}")

        # Next steps
        if self.next_steps:
            Console.subheader("Recommended Next Steps")
            for i, step in enumerate(self.next_steps, 1):
                print(f"  {i}. {step}")


def validate_target(target: str) -> bool:
    """
    Validate target as IP address or hostname.

    Returns True if valid, raises ValueError if not.
    """
    if not target:
        raise ValueError("Target cannot be empty")

    # Try as IP address first
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        pass

    # Validate as hostname
    if not re.match(r"^[a-zA-Z0-9._-]+$", target):
        raise ValueError(f"Invalid target: {target!r} — must be an IP or hostname (alphanumeric, dots, hyphens, underscores)")

    return True


def validate_domain(domain: str) -> bool:
    """
    Validate domain name.

    Returns True if valid, raises ValueError if not.
    """
    if not domain:
        raise ValueError("Domain cannot be empty")

    if not re.match(r"^[a-zA-Z0-9.-]+$", domain):
        raise ValueError(f"Invalid domain: {domain!r} — must be alphanumeric with dots and hyphens")

    return True


def safe_write_file(filepath: Path, content: str) -> bool:
    """
    Safely write content to a file with error handling.

    Returns True on success, False on failure.
    """
    try:
        filepath.parent.mkdir(parents=True, exist_ok=True)
        with open(filepath, "w") as f:
            f.write(content)
        return True
    except (OSError, IOError) as e:
        Console.error(f"Failed to write {filepath}: {e}")
        return False


def _is_root() -> bool:
    """Check if the current process is running as root."""
    return os.geteuid() == 0


def fix_ownership(path: Path):
    """Fix file/directory ownership after a sudo command.

    When a tool runs via sudo, its output files are owned by root.
    This resets them to the real user (SUDO_UID/SUDO_GID) so the
    session directory stays accessible without sudo.
    """
    if _is_root():
        # Already root — nothing to fix
        return
    uid = os.environ.get("SUDO_UID")
    gid = os.environ.get("SUDO_GID")
    if not uid:
        # Not running under sudo — files already owned by us
        return
    uid, gid = int(uid), int(gid or uid)
    p = Path(path)
    if p.is_file():
        try:
            os.chown(p, uid, gid)
        except OSError:
            pass
    elif p.is_dir():
        for f in p.rglob("*"):
            try:
                os.chown(f, uid, gid)
            except OSError:
                pass
        try:
            os.chown(p, uid, gid)
        except OSError:
            pass


def run_command(
    command: list[str],
    timeout: int = 300,
    capture_output: bool = True,
    sudo: bool = False,
) -> tuple[int, str, str]:
    """
    Run a shell command and return (returncode, stdout, stderr).

    Args:
        command: Command as list of arguments
        timeout: Timeout in seconds
        capture_output: Whether to capture output
        sudo: Prepend 'sudo' if not already root

    Returns:
        Tuple of (returncode, stdout, stderr)
    """
    import time as _time

    # Prepend sudo if requested and not already root
    if sudo and not _is_root() and command[0] != "sudo":
        command = ["sudo"] + command

    cmd_str = " ".join(command)
    start = _time.monotonic()

    try:
        result = subprocess.run(
            command,
            capture_output=capture_output,
            text=True,
            timeout=timeout,
        )
        duration = _time.monotonic() - start
        stderr_stripped = result.stderr.strip() if result.stderr else ""

        # Log command execution
        if _logger:
            _logger.command(
                cmd=cmd_str,
                returncode=result.returncode,
                stdout_len=len(result.stdout) if result.stdout else 0,
                stderr=stderr_stripped,
                duration_s=duration,
            )

        # Print stderr on non-zero return code
        if result.returncode != 0 and stderr_stripped:
            Console.warning(f"stderr: {stderr_stripped[:200]}")

        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        duration = _time.monotonic() - start
        Console.error(f"Command timed out after {timeout}s: {cmd_str}")
        if _logger:
            _logger.command(cmd=cmd_str, returncode=TIMEOUT_RC, stdout_len=0, stderr="Timeout", duration_s=duration)
        return TIMEOUT_RC, "", "Timeout"
    except FileNotFoundError:
        duration = _time.monotonic() - start
        Console.error(f"Command not found: {command[0]}")
        if _logger:
            _logger.command(cmd=cmd_str, returncode=-1, stdout_len=0, stderr=f"Command not found: {command[0]}", duration_s=duration)
        return -1, "", f"Command not found: {command[0]}"
    except (OSError, subprocess.SubprocessError) as e:
        duration = _time.monotonic() - start
        Console.error(f"Error running command: {e}")
        if _logger:
            _logger.command(cmd=cmd_str, returncode=-1, stdout_len=0, stderr=str(e), duration_s=duration)
        return -1, "", str(e)


def run_nmap_scripts(
    target: str,
    scripts: str,
    port: int | str,
    output_file: Path,
    timeout: int = 60,
    extra_args: list[str] | None = None,
) -> tuple[int, str, str]:
    """
    Run nmap with specific scripts against a port.

    Args:
        target: Target IP/hostname
        scripts: Comma-separated nmap script names
        port: Port number(s) to scan
        output_file: Path for -oN output
        timeout: Command timeout
        extra_args: Additional nmap arguments

    Returns:
        Tuple of (returncode, stdout, stderr)
    """
    command = [
        "nmap", "--script", scripts,
        "-p", str(port), "-oN", str(output_file),
        target
    ]
    if extra_args:
        command = command[:-1] + extra_args + [target]
    return run_command(command, timeout=timeout)


def banner_grab(host: str, port: int, timeout: int = 5, send_data: bytes = b"") -> str:
    """
    Grab a service banner from a host:port via raw socket.

    Args:
        host: Target IP or hostname
        port: Target port number
        timeout: Socket timeout in seconds
        send_data: Optional bytes to send before reading (e.g. HTTP request)

    Returns:
        The banner string, or empty string on failure.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((host, port))
        if send_data:
            sock.sendall(send_data)
        banner = sock.recv(4096).decode(errors="replace").strip()
        return banner
    except socket.timeout:
        Console.warning(f"Banner grab timed out: {host}:{port}")
        return ""
    except ConnectionRefusedError:
        Console.warning(f"Connection refused: {host}:{port}")
        return ""
    except OSError as e:
        Console.warning(f"Banner grab failed for {host}:{port}: {e}")
        return ""
    finally:
        sock.close()


def print_module_summary(
    title: str,
    session: "ReconSession",
    category_filter: str | None = None,
):
    """
    Print a standard module summary (findings + credentials).

    Args:
        title: Header title (e.g., "Linux Recon Summary")
        session: The current ReconSession
        category_filter: If set, only show findings matching this category
    """
    Console.header(title)

    if session.hostname:
        Console.info(f"Hostname: {session.hostname}")
    if session.domain:
        Console.info(f"Domain: {session.domain}")

    all_findings = session.findings
    if category_filter:
        all_findings = [f for f in all_findings if f.category == category_filter]

    critical = [f for f in all_findings if f.severity == "critical"]
    high = [f for f in all_findings if f.severity == "high"]

    if critical:
        Console.subheader("Critical Findings")
        for finding in critical:
            Console.error(f"{finding.title}: {finding.description}")

    if high:
        Console.subheader("High Severity Findings")
        for finding in high:
            Console.warning(f"{finding.title}: {finding.description}")

    if session.credentials:
        Console.subheader("Credentials Found")
        for cred in session.credentials:
            status = "VALID" if cred.valid else "unverified"
            pwd_display = cred.password if cred.password else "[empty/hash]"
            Console.success(f"{cred.username}:{pwd_display} ({status}) - {cred.source}")


def parse_nmap_xml(xml_file: Path) -> list[PortInfo]:
    """
    Parse nmap XML output and return list of PortInfo.

    Args:
        xml_file: Path to nmap XML output file

    Returns:
        List of PortInfo objects
    """
    ports = []
    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()

        for host in root.findall(".//host"):
            for port_elem in host.findall(".//port"):
                port_num = int(port_elem.get("portid", 0))
                protocol = port_elem.get("protocol", "tcp")

                state_elem = port_elem.find("state")
                state = state_elem.get("state", "unknown") if state_elem is not None else "unknown"

                service_elem = port_elem.find("service")
                if service_elem is not None:
                    service = service_elem.get("name", "unknown")
                    product = service_elem.get("product", "")
                    version = service_elem.get("version", "")
                    extra = service_elem.get("extrainfo", "")
                else:
                    service = "unknown"
                    product = ""
                    version = ""
                    extra = ""

                ports.append(PortInfo(
                    port=port_num,
                    protocol=protocol,
                    state=state,
                    service=service,
                    product=product,
                    version=version,
                    extra_info=extra,
                ))

    except (ET.ParseError, OSError) as e:
        Console.error(f"Failed to parse nmap XML {xml_file}: {e}")

    return ports


def detect_os(ports: list[PortInfo]) -> str:
    """
    Detect OS type from open ports and service banners.

    Args:
        ports: List of PortInfo from scan

    Returns:
        "linux", "windows", or "unknown"
    """
    from .config import OS_PATTERNS

    linux_score = 0
    windows_score = 0

    for port in ports:
        # Check service name and version
        check_strings = [
            port.service.lower(),
            port.product.lower(),
            port.version.lower(),
            port.extra_info.lower(),
        ]

        combined = " ".join(check_strings)

        for pattern in OS_PATTERNS["linux"]:
            if pattern in combined:
                linux_score += 1

        for pattern in OS_PATTERNS["windows"]:
            if pattern in combined:
                windows_score += 1

    # Windows-specific ports
    windows_ports = {135, 139, 445, 3389, 5985, 5986}
    open_ports = {p.port for p in ports}
    if open_ports & windows_ports:
        windows_score += len(open_ports & windows_ports)

    # Linux often has SSH on 22
    if 22 in open_ports:
        linux_score += 1

    if windows_score > linux_score:
        return "windows"
    elif linux_score > windows_score:
        return "linux"
    return "unknown"


def detect_ad_environment(ports: list[PortInfo]) -> bool:
    """
    Detect if target is likely an Active Directory environment.

    Args:
        ports: List of PortInfo from scan

    Returns:
        True if AD indicators are present
    """
    from .config import AD_INDICATOR_PORTS

    open_ports = {p.port for p in ports}
    ad_ports = set(AD_INDICATOR_PORTS)

    # If we see Kerberos (88) and LDAP (389), it's likely AD
    if 88 in open_ports and 389 in open_ports:
        return True

    # Multiple AD-related ports
    if len(open_ports & ad_ports) >= 3:
        return True

    return False


def run_modules_parallel(
    modules: list[tuple[type, dict]],
    config,
    session: ReconSession,
    max_workers: int = 3,
) -> None:
    """Run multiple ReconModule subclasses in parallel.

    Args:
        modules: List of (ModuleClass, kwargs) tuples
        config: Config instance
        session: Shared ReconSession (thread-safe)
        max_workers: Maximum concurrent modules
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {}
        for cls, kwargs in modules:
            future = pool.submit(cls(config, session, **kwargs).run)
            futures[future] = cls.MODULE_NAME

        for future in as_completed(futures):
            name = futures[future]
            try:
                future.result()
                Console.success(f"{name} completed")
            except Exception as e:
                Console.error(f"{name} failed: {e}")
