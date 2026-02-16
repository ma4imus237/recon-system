"""
Configuration for CTF Recon Automation

Contains Kali Linux 2025 default paths and tool configurations.
"""

import re
import shutil
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional


# Kali 2025 Standard Wordlist Paths
WORDLISTS = {
    # Directory enumeration
    "directory_large": "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
    "directory_small": "/usr/share/wordlists/dirb/common.txt",
    "directory_big": "/usr/share/wordlists/dirb/big.txt",

    # DNS / Subdomains
    "subdomains_small": "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
    "subdomains_large": "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-20000.txt",

    # Usernames
    "users_names": "/usr/share/wordlists/seclists/Usernames/Names/names.txt",
    "users_common": "/usr/share/wordlists/seclists/Usernames/top-usernames-shortlist.txt",

    # Passwords
    "passwords_rockyou": "/usr/share/wordlists/rockyou.txt",
    "passwords_common": "/usr/share/wordlists/seclists/Passwords/Common-Credentials/10k-most-common.txt",

    # Web content
    "web_common": "/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt",
    "web_raft": "/usr/share/wordlists/seclists/Discovery/Web-Content/raft-medium-words.txt",

    # API endpoints
    "api_endpoints": "/usr/share/wordlists/seclists/Discovery/Web-Content/api/api-endpoints.txt",
}


# Service to port mapping
SERVICE_PORTS = {
    # Common services
    "ftp": [21],
    "ssh": [22],
    "telnet": [23],
    "smtp": [25, 465, 587],
    "dns": [53],
    "http": [80, 8080, 8000, 8888],
    "https": [443, 8443],
    "pop3": [110, 995],
    "imap": [143, 993],
    "smb": [139, 445],
    "ldap": [389, 636],
    "mssql": [1433],
    "mysql": [3306],
    "rdp": [3389],
    "postgresql": [5432],
    "winrm": [5985, 5986],
    "nfs": [2049],
    "vnc": [5900, 5901],
    "redis": [6379],
    "mongodb": [27017],

    # Additional services
    "snmp": [161, 162],
    "rmi": [1099],
    "docker": [2375, 2376],
    "elasticsearch": [9200, 9300],

    # Kerberos / AD
    "kerberos": [88],
    "kpasswd": [464],
    "ldap_gc": [3268, 3269],
}


# OS Detection patterns from nmap
OS_PATTERNS = {
    "linux": [
        "linux", "ubuntu", "debian", "centos", "fedora", "redhat",
        "openssh", "apache", "nginx"
    ],
    "windows": [
        "windows", "microsoft", "iis", "smb", "netbios",
        "ms-sql", "rdp"
    ],
}


# Ports that suggest Active Directory
AD_INDICATOR_PORTS = [88, 389, 636, 445, 3268, 3269, 5985]

# Web service ports (canonical list — use everywhere instead of inline lists)
WEB_PORTS = [80, 443, 8080, 8000, 8443, 8888]

# Timeout constants (seconds)
TIMEOUTS = {
    "quick": 30,
    "standard": 120,
    "extended": 300,
    "scan": 600,
    "long_scan": 1200,
}


def _sanitize_dirname(name: str) -> str:
    """Sanitize a string for use as directory name."""
    name = name.replace(".", "_")
    return re.sub(r"[^a-zA-Z0-9_-]", "_", name)


@dataclass
class RuntimeContext:
    """Runtime context: credentials, shell access, and domain info.

    Separated from static scan configuration so that credential state
    can evolve independently during a session.
    """

    domain: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    hash: Optional[str] = None
    shell_type: str = ""  # ssh, winrm (auto-detect if empty)
    ssh_key: Optional[str] = None  # Path to SSH private key


@dataclass
class Config:
    """Main configuration class for recon session."""

    # Target information
    target: str = ""

    # Runtime context (credentials, shell access, domain)
    runtime: RuntimeContext = field(default_factory=RuntimeContext)

    # Output settings
    output_dir: Path = field(default_factory=lambda: Path("results"))
    verbose: bool = False
    interactive: bool = True

    # Scan settings
    scan_udp: bool = False
    aggressive: bool = False
    full_scan: bool = False  # --full: aggressive all-inclusive scan mode

    # Logging
    log_level: str = "info"  # quiet, info, debug

    # Rate limiting
    nmap_rate: int = 5000  # --min-rate for nmap

    # AutoRecon integration
    autorecon_timeout: int = 3600  # seconds
    autorecon_extra_args: str = ""
    max_scans: int = 50  # concurrent scan limit

    # Report settings
    generate_pdf: bool = True

    # Backward-compatible properties for runtime context fields
    @property
    def domain(self) -> Optional[str]:
        return self.runtime.domain

    @domain.setter
    def domain(self, value: Optional[str]) -> None:
        self.runtime.domain = value

    @property
    def username(self) -> Optional[str]:
        return self.runtime.username

    @username.setter
    def username(self, value: Optional[str]) -> None:
        self.runtime.username = value

    @property
    def password(self) -> Optional[str]:
        return self.runtime.password

    @password.setter
    def password(self, value: Optional[str]) -> None:
        self.runtime.password = value

    @property
    def hash(self) -> Optional[str]:
        return self.runtime.hash

    @hash.setter
    def hash(self, value: Optional[str]) -> None:
        self.runtime.hash = value

    @property
    def shell_type(self) -> str:
        return self.runtime.shell_type

    @shell_type.setter
    def shell_type(self, value: str) -> None:
        self.runtime.shell_type = value

    @property
    def ssh_key(self) -> Optional[str]:
        return self.runtime.ssh_key

    @ssh_key.setter
    def ssh_key(self, value: Optional[str]) -> None:
        self.runtime.ssh_key = value

    def __post_init__(self):
        """Initialize output directory structure."""
        if self.target:
            self.target_dir = self.output_dir / _sanitize_dirname(self.target)
        else:
            self.target_dir = self.output_dir

    def setup_target_directory(self) -> Path:
        """Create target-specific output directory."""
        if not self.target:
            raise ValueError("Target not set")

        self.target_dir = self.output_dir / _sanitize_dirname(self.target)
        self.target_dir.mkdir(parents=True, exist_ok=True)

        # Create subdirectories
        (self.target_dir / "nmap").mkdir(exist_ok=True)
        (self.target_dir / "web").mkdir(exist_ok=True)
        (self.target_dir / "loot").mkdir(exist_ok=True)

        return self.target_dir


# Tool paths (assuming Kali standard installation)
TOOLS = {
    "nmap": "/usr/bin/nmap",
    "gobuster": "/usr/bin/gobuster",
    "smbclient": "/usr/bin/smbclient",
    "smbmap": "/usr/bin/smbmap",
    "enum4linux": "/usr/bin/enum4linux-ng",
    "crackmapexec": "/usr/bin/crackmapexec",
    "whatweb": "/usr/bin/whatweb",
    "nikto": "/usr/bin/nikto",
    "wpscan": "/usr/bin/wpscan",
    "kerbrute": "/usr/bin/kerbrute",
    "rpcclient": "/usr/bin/rpcclient",
    "ldapsearch": "/usr/bin/ldapsearch",
    "snmpwalk": "/usr/bin/snmpwalk",
    "snmp-check": "/usr/bin/snmp-check",
    "onesixtyone": "/usr/bin/onesixtyone",

    # Impacket tools
    "GetNPUsers": "impacket-GetNPUsers",
    "GetUserSPNs": "impacket-GetUserSPNs",
    "secretsdump": "impacket-secretsdump",
    "psexec": "impacket-psexec",
    "smbexec": "impacket-smbexec",
}


# Required tools per module (for preflight checks)
MODULE_TOOLS = {
    "initial": ["nmap"],
    "linux": ["nmap"],
    "windows": ["nmap", "smbclient", "smbmap"],
    "web": ["curl", "gobuster", "whatweb"],
    "ad": ["ldapsearch", "crackmapexec"],
    "report": [],
    "post_exploit": [],
    "autorecon": ["autorecon"],
    "services": ["nmap"],
}


def check_tools(module: str) -> list[str]:
    """
    Check which required tools for a module are missing.

    Tries the plugin registry first (REQUIRED_TOOLS on the class),
    then falls back to the static MODULE_TOOLS dict.

    Args:
        module: Module name (initial, linux, windows, web, ad, services, ...)

    Returns:
        List of missing tool names (empty if all present)
    """
    # Try registry first for dynamic lookup
    try:
        from .base import get_module_class
        cls = get_module_class(module)
        if cls is not None:
            required = cls.REQUIRED_TOOLS
        else:
            required = MODULE_TOOLS.get(module, [])
    except ImportError:
        required = MODULE_TOOLS.get(module, [])

    missing = []
    for tool in required:
        path = TOOLS.get(tool, tool)
        if shutil.which(path) is None and shutil.which(tool) is None:
            missing.append(tool)
    return missing


# Nmap script categories for different services
NMAP_SCRIPTS = {
    "ftp": "ftp-anon,ftp-bounce,ftp-vsftpd-backdoor,ftp-vuln-cve2010-4221",
    "ssh": "ssh2-enum-algos,ssh-hostkey,ssh-auth-methods",
    "smtp": "smtp-commands,smtp-enum-users,smtp-vuln-cve2010-4344",
    "http": "http-title,http-headers,http-methods,http-robots.txt",
    "smb": "smb-os-discovery,smb-security-mode,smb-enum-shares,smb-enum-users",
    "ldap": "ldap-rootdse,ldap-search",
    "mssql": "ms-sql-info,ms-sql-empty-password,ms-sql-config",
    "mysql": "mysql-info,mysql-enum,mysql-empty-password",
    "rdp": "rdp-ntlm-info,rdp-enum-encryption",
    "nfs": "nfs-ls,nfs-showmount,nfs-statfs",
    "dns": "dns-zone-transfer,dns-nsid",
    "snmp": "snmp-info,snmp-brute,snmp-processes,snmp-win32-software,snmp-interfaces,snmp-netstat",
    "rmi": "rmi-dumpregistry,rmi-vuln-classloader",
}
