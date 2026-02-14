"""
Findings Extractor Module

Parses AutoRecon service-specific outputs and generates structured
Finding and Credential objects for the ReconSession.
"""

import re
from pathlib import Path

from .utils import Console, ReconSession, Finding, Credential


# Pattern: tcp_{port}_{service}_{tool}.txt
_FILENAME_RE = re.compile(r"tcp_(\d+)_(\w+?)_(.+?)\.txt$")


def extract_all_findings(scan_dir: Path, session: ReconSession) -> None:
    """
    Iterate over all tcp*/ service directories in an AutoRecon scan dir,
    detect service type from filenames, and run the appropriate parser.
    """
    Console.header("Extracting Findings from AutoRecon Outputs")

    if not scan_dir.is_dir():
        Console.warning(f"Scan directory not found: {scan_dir}")
        return

    findings_before = len(session.findings)
    creds_before = len(session.credentials)

    # Process each service directory (tcp22/, tcp80/, tcp445/, etc.)
    for service_dir in sorted(scan_dir.iterdir()):
        if not service_dir.is_dir():
            continue
        if not service_dir.name.startswith("tcp") and not service_dir.name.startswith("udp"):
            continue

        for fpath in sorted(service_dir.iterdir()):
            if not fpath.is_file() or fpath.suffix != ".txt":
                continue
            if fpath.name == "xml":
                continue

            _parse_service_file(fpath, session)

    # Also parse top-level nmap scan files
    for fpath in sorted(scan_dir.iterdir()):
        if not fpath.is_file() or fpath.suffix != ".txt":
            continue
        name_lower = fpath.name.lower()
        if "nmap" in name_lower:
            _parse_nmap_txt(fpath, session)

    new_findings = len(session.findings) - findings_before
    new_creds = len(session.credentials) - creds_before
    Console.success(f"Extraction complete: {new_findings} new findings, {new_creds} new credentials")


def _parse_service_file(fpath: Path, session: ReconSession) -> None:
    """Route a service output file to the correct parser based on filename."""
    name = fpath.name.lower()

    try:
        content = fpath.read_text(errors="replace")
    except (OSError, IOError) as e:
        Console.warning(f"Could not read {fpath.name}: {e}")
        return

    if not content.strip():
        return

    # Route to service-specific parsers
    if "smb" in name or "enum4linux" in name:
        _parse_smb(content, session, fpath.name)
    elif "http" in name and "feroxbuster" in name:
        _parse_feroxbuster(content, session, fpath.name)
    elif "http" in name and "nikto" in name:
        _parse_nikto(content, session, fpath.name)
    elif "http" in name and "whatweb" in name:
        _parse_whatweb(content, session, fpath.name)
    elif "http" in name and "nmap" in name:
        _parse_http_nmap(content, session, fpath.name)
    elif "http" in name and "curl" in name:
        _parse_http_curl(content, session, fpath.name)
    elif "ftp" in name and "nmap" in name:
        _parse_ftp(content, session, fpath.name)
    elif "ssh" in name and "nmap" in name:
        _parse_ssh(content, session, fpath.name)
    elif "ldap" in name:
        _parse_ldap(content, session, fpath.name)
    elif "rdp" in name and "nmap" in name:
        _parse_rdp(content, session, fpath.name)
    elif "mysql" in name:
        _parse_mysql(content, session, fpath.name)
    elif "redis" in name:
        _parse_redis(content, session, fpath.name)
    elif "nfs" in name or "showmount" in name:
        _parse_nfs(content, session, fpath.name)
    elif "snmp" in name:
        _parse_snmp(content, session, fpath.name)
    elif "rmi" in name:
        _parse_rmi(content, session, fpath.name)


# ---------------------------------------------------------------------------
# SMB Parser
# ---------------------------------------------------------------------------

def _parse_smb(content: str, session: ReconSession, source: str) -> None:
    """Parse SMB scan outputs."""
    lower = content.lower()

    # Anonymous access
    if "anonymous" in lower and ("allowed" in lower or "success" in lower or "read" in lower):
        session.add_finding(Finding(
            category="smb",
            title="SMB Anonymous Access",
            description="Anonymous/guest access appears to be allowed on SMB shares.",
            severity="medium",
        ))

    # MS17-010 / EternalBlue
    if "ms17-010" in lower or "eternalblue" in lower:
        sev = "critical" if "vulnerable" in lower else "high"
        session.add_finding(Finding(
            category="smb",
            title="MS17-010 (EternalBlue)",
            description="Target may be vulnerable to EternalBlue (MS17-010).",
            severity=sev,
        ))

    # SMB signing
    if "signing" in lower and ("not required" in lower or "disabled" in lower):
        session.add_finding(Finding(
            category="smb",
            title="SMB Signing Not Required",
            description="SMB signing is not required — enables relay attacks.",
            severity="medium",
        ))

    # OS discovery from enum4linux / nmap smb-os-discovery
    os_match = re.search(r"OS:\s*(.+)", content)
    if os_match:
        session.add_finding(Finding(
            category="smb",
            title="SMB OS Discovery",
            description=f"OS identified via SMB: {os_match.group(1).strip()}",
            severity="info",
        ))

    # User enumeration from enum4linux
    user_matches = re.findall(r"user:\[([^\]]+)\]", content, re.IGNORECASE)
    if user_matches:
        users = list(set(user_matches))
        session.add_finding(Finding(
            category="smb",
            title=f"SMB User Enumeration ({len(users)} users)",
            description=f"Users discovered via SMB: {', '.join(users[:20])}",
            severity="low",
            data={"users": users[:50]},
        ))

    # Share enumeration
    share_matches = re.findall(r"(?:^\s*|Disk\s+)([\w$]+)\s+(?:Disk|IPC|Printer)", content, re.MULTILINE)
    if share_matches:
        shares = list(set(share_matches))
        session.add_finding(Finding(
            category="smb",
            title=f"SMB Shares Enumerated ({len(shares)})",
            description=f"Shares found: {', '.join(shares)}",
            severity="info",
            data={"shares": shares},
        ))


# ---------------------------------------------------------------------------
# HTTP Parsers
# ---------------------------------------------------------------------------

def _parse_feroxbuster(content: str, session: ReconSession, source: str) -> None:
    """Parse feroxbuster/gobuster directory enumeration output."""
    interesting_paths = []
    all_200_paths = []
    php_asp_files = []
    interesting_patterns = [
        "/admin", "/backup", "/config", "/.git", "/.env", "/upload",
        "/shell", "/cmd", "/console", "/manager", "/phpmyadmin",
        "/wp-admin", "/wp-login", "/api", "/swagger", "/graphql",
        "/debug", "/test", "/secret", "/private", "/internal",
        "/dev", "/cgi-bin", "/server-status",
    ]
    # Standard paths to exclude from the "all 200s" list
    _STANDARD_PATHS = ("/index", "/icons", "/images", "/css", "/js", "/static",
                       "/assets", "/fonts", "/img", "/media", "/favicon")

    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        # feroxbuster format: STATUS   Xc  Xl  Xw  Xch  URL
        # or simpler: /path (Status: 200)
        match = re.search(r"(https?://\S+|/\S+)", line)
        if match:
            path = match.group(1)
            path_lower = path.lower()
            for pattern in interesting_patterns:
                if pattern in path_lower:
                    interesting_paths.append(path)
                    break

        # Status 200/301/302 on all paths
        status_match = re.match(r"(\d{3})\s+", line)
        if status_match:
            status = int(status_match.group(1))
            url_match = re.search(r"(https?://\S+)", line)
            if url_match:
                url = url_match.group(1)
                url_lower = url.lower()

                if status in (200, 301, 302, 403):
                    for pattern in interesting_patterns:
                        if pattern in url_lower:
                            if url not in interesting_paths:
                                interesting_paths.append(url)
                            break

                # Collect all non-standard status-200 paths
                if status == 200:
                    if not any(sp in url_lower for sp in _STANDARD_PATHS):
                        all_200_paths.append(url)

                    # Flag PHP/ASP files (confirms backend technology)
                    if url_lower.endswith((".php", ".asp", ".aspx", ".jsp")):
                        php_asp_files.append(url)

    if interesting_paths:
        session.add_finding(Finding(
            category="web",
            title=f"Interesting Web Paths ({len(interesting_paths)})",
            description="Directory enumeration found potentially interesting paths.",
            severity="medium" if any("admin" in p.lower() or ".git" in p.lower() or ".env" in p.lower() for p in interesting_paths) else "low",
            data={"paths": interesting_paths[:30]},
        ))

    # Report non-standard 200s that weren't already flagged as interesting
    extra_200s = [p for p in all_200_paths if p not in interesting_paths]
    if extra_200s:
        session.add_finding(Finding(
            category="web",
            title=f"Accessible Paths — Status 200 ({len(extra_200s)})",
            description="Non-standard paths returning HTTP 200.",
            severity="low",
            data={"paths": extra_200s[:30]},
        ))

    # Report PHP/ASP/JSP backend files
    if php_asp_files:
        # Determine technology
        techs = set()
        for f in php_asp_files:
            fl = f.lower()
            if fl.endswith(".php"):
                techs.add("PHP")
            elif fl.endswith((".asp", ".aspx")):
                techs.add("ASP.NET")
            elif fl.endswith(".jsp"):
                techs.add("Java/JSP")
        session.add_finding(Finding(
            category="web",
            title=f"Backend Technology: {', '.join(sorted(techs))}",
            description=f"Server-side files confirm backend: {', '.join(php_asp_files[:5])}",
            severity="info",
            data={"technologies": sorted(techs), "files": php_asp_files[:15]},
        ))


def _parse_nikto(content: str, session: ReconSession, source: str) -> None:
    """Parse Nikto web vulnerability scanner output."""
    vulns = []
    outdated_findings = []
    interesting_paths = []

    # Lines to skip (metadata, not real findings)
    _SKIP_PATTERNS = ("server:", "target", "start time", "end time", "host(s) tested",
                      "requests:", "error(s)", "item(s) reported")
    # Paths worth flagging individually
    _INTERESTING_DIRS = ("/dev", "/admin", "/backup", "/config", "/.git", "/.env",
                         "/test", "/debug", "/console", "/manager", "/phpmyadmin",
                         "/secret", "/private", "/internal", "/server-status", "/server-info")

    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Nikto findings start with + or OSVDB
        if line.startswith("+"):
            stripped = line.lstrip("+ ")
            if any(p in stripped.lower() for p in _SKIP_PATTERNS):
                continue

            stripped_lower = stripped.lower()

            # Separate outdated software findings
            if "outdated" in stripped_lower or "appears to be outdated" in stripped_lower:
                outdated_findings.append(stripped)
                continue

            # Separate interesting path findings
            for idir in _INTERESTING_DIRS:
                if idir in stripped_lower:
                    interesting_paths.append(stripped)
                    break
            else:
                vulns.append(stripped)
        elif "OSVDB" in line.upper():
            vulns.append(line)

    # Emit outdated software as separate high-visibility finding
    if outdated_findings:
        session.add_finding(Finding(
            category="web",
            title=f"Outdated Software ({len(outdated_findings)})",
            description=f"Nikto flagged outdated software: {outdated_findings[0][:120]}",
            severity="medium",
            data={"outdated": outdated_findings[:10]},
        ))

    # Emit interesting paths as separate finding
    if interesting_paths:
        session.add_finding(Finding(
            category="web",
            title=f"Nikto Interesting Paths ({len(interesting_paths)})",
            description=f"Nikto found interesting paths/directories.",
            severity="medium",
            data={"paths": interesting_paths[:15]},
        ))

    # Remaining Nikto findings
    if vulns:
        severity = "medium"
        for v in vulns:
            vl = v.lower()
            if "xss" in vl or "injection" in vl or "rce" in vl or "rfi" in vl:
                severity = "high"
                break

        session.add_finding(Finding(
            category="web",
            title=f"Nikto Findings ({len(vulns)})",
            description=f"Nikto identified potential issues: {vulns[0][:100]}",
            severity=severity,
            data={"findings": vulns[:20]},
        ))


def _parse_whatweb(content: str, session: ReconSession, source: str) -> None:
    """Parse WhatWeb technology fingerprinting output."""
    technologies = []
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        # WhatWeb format: URL [STATUS] TECH, TECH, ...
        tech_matches = re.findall(r"\b(Apache|Nginx|IIS|PHP|ASP\.NET|WordPress|Joomla|Drupal|jQuery|Bootstrap|Python|Ruby|Node\.js|Express)\b[/\s]*([\d.]*)", line, re.IGNORECASE)
        for tech, version in tech_matches:
            entry = f"{tech} {version}".strip() if version else tech
            if entry not in technologies:
                technologies.append(entry)

    if technologies:
        session.add_finding(Finding(
            category="web",
            title="Web Technologies Detected",
            description=f"Technologies: {', '.join(technologies)}",
            severity="info",
            data={"technologies": technologies},
        ))


def _parse_http_nmap(content: str, session: ReconSession, source: str) -> None:
    """Parse HTTP nmap script output."""
    lower = content.lower()

    # Title extraction
    title_match = re.search(r"http-title:\s*(.+)", content)
    if title_match:
        title = title_match.group(1).strip()
        if title.lower() not in ("site doesn't have a title", ""):
            session.add_finding(Finding(
                category="web",
                title=f"HTTP Title: {title[:80]}",
                description=f"Page title discovered: {title}",
                severity="info",
            ))

    # Server header
    server_match = re.search(r"http-server-header:\s*(.+)", content)
    if server_match:
        server = server_match.group(1).strip()
        session.add_finding(Finding(
            category="web",
            title=f"HTTP Server: {server[:80]}",
            description=f"Server header: {server}",
            severity="info",
        ))

    # Dangerous methods — only from nmap http-methods script output
    if "http-methods" in lower:
        # Look for explicit PUT in the Allowed/Supported methods line
        import re as _re
        methods_match = _re.search(r"(?:Supported Methods|Potentially risky methods):\s*(.+)", content, _re.IGNORECASE)
        if methods_match and "PUT" in methods_match.group(1).upper():
            session.add_finding(Finding(
                category="web",
                title="HTTP PUT Method Enabled",
                description="PUT method may be enabled — potential file upload vulnerability.",
                severity="high",
            ))


def _parse_http_curl(content: str, session: ReconSession, source: str) -> None:
    """Parse curl HTML output for basic indicators."""
    lower = content.lower()

    # Check for login forms
    if "<form" in lower and ("login" in lower or "password" in lower or "username" in lower):
        session.add_finding(Finding(
            category="web",
            title="Login Form Detected",
            description="HTML page contains a login form.",
            severity="info",
        ))

    # SSRF indicator: forms with URL/site input fields
    url_input_match = re.findall(
        r'<input[^>]*(?:name|id)\s*=\s*["\']?(url|site|uri|path|host|target|domain|link|fetch|page|redirect|file|cmd)["\']?[^>]*>',
        content, re.IGNORECASE,
    )
    if url_input_match:
        param_names = list(set(m.lower() for m in url_input_match))
        session.add_finding(Finding(
            category="web",
            title="SSRF/LFI Vector — URL Input Form",
            description=f"Form contains URL-like input parameter(s): {', '.join(param_names)}. Test for SSRF/LFI.",
            severity="high",
            data={"parameters": param_names},
        ))

    # Debug/test checkboxes or hidden debug params
    debug_match = re.findall(
        r'<input[^>]*(?:name|id)\s*=\s*["\']?(debug|test|verbose|admin|dev)["\']?[^>]*>',
        content, re.IGNORECASE,
    )
    if debug_match:
        param_names = list(set(m.lower() for m in debug_match))
        session.add_finding(Finding(
            category="web",
            title="Debug/Test Parameters Detected",
            description=f"Form contains debug-related parameter(s): {', '.join(param_names)}.",
            severity="medium",
            data={"parameters": param_names},
        ))

    # Hostname extraction from HTML content (links, meta, footer)
    hostname_patterns = re.findall(
        r'(?:href|src|action|content)\s*=\s*["\']https?://([a-zA-Z0-9._-]+\.[a-zA-Z]{2,})',
        content, re.IGNORECASE,
    )
    for hostname in set(hostname_patterns):
        # Skip common CDN/external domains
        if any(ext in hostname.lower() for ext in ("google", "jquery", "cdn", "cloudflare", "bootstrap")):
            continue
        if not session.hostname:
            session.hostname = hostname
        elif hostname != session.hostname and hostname not in (session.domain or ""):
            session.add_finding(Finding(
                category="web",
                title=f"Additional Hostname: {hostname}",
                description=f"Found hostname in HTML content: {hostname}",
                severity="info",
                data={"hostname": hostname},
            ))

    # Check for CMS indicators
    if "wp-content" in lower or "wordpress" in lower:
        session.add_finding(Finding(
            category="web",
            title="WordPress Detected",
            description="WordPress CMS detected in page content.",
            severity="info",
        ))
    elif "joomla" in lower:
        session.add_finding(Finding(
            category="web",
            title="Joomla Detected",
            description="Joomla CMS detected in page content.",
            severity="info",
        ))


# ---------------------------------------------------------------------------
# FTP Parser
# ---------------------------------------------------------------------------

def _parse_ftp(content: str, session: ReconSession, source: str) -> None:
    """Parse FTP nmap output."""
    lower = content.lower()

    if "anonymous" in lower and ("allowed" in lower or "login ok" in lower or "ftp-anon" in lower):
        session.add_finding(Finding(
            category="ftp",
            title="FTP Anonymous Login",
            description="FTP anonymous login is allowed.",
            severity="medium",
        ))
        session.add_credential(Credential(
            username="anonymous",
            password="anonymous@",
            source="ftp-anon",
            valid=True,
        ))

    if "vsftpd 2.3.4" in lower:
        session.add_finding(Finding(
            category="ftp",
            title="vsftpd 2.3.4 Backdoor (CVE-2011-2523)",
            description="vsftpd 2.3.4 detected — known backdoor vulnerability.",
            severity="critical",
        ))

    if "proftpd" in lower and "1.3.3c" in lower:
        session.add_finding(Finding(
            category="ftp",
            title="ProFTPD 1.3.3c RCE",
            description="ProFTPD 1.3.3c detected — vulnerable to remote code execution.",
            severity="critical",
        ))

    # Version extraction
    version_match = re.search(r"(?:vsftpd|ProFTPD|Pure-FTPd|FileZilla)\s*[\d.]+", content, re.IGNORECASE)
    if version_match:
        session.add_finding(Finding(
            category="ftp",
            title=f"FTP Version: {version_match.group(0)}",
            description=f"FTP server version identified: {version_match.group(0)}",
            severity="info",
        ))


# ---------------------------------------------------------------------------
# SSH Parser
# ---------------------------------------------------------------------------

def _parse_ssh(content: str, session: ReconSession, source: str) -> None:
    """Parse SSH nmap output."""
    # Version extraction
    version_match = re.search(r"OpenSSH[_ ](\d+\.\d+\S*)", content, re.IGNORECASE)
    if version_match:
        version = version_match.group(1)
        session.add_finding(Finding(
            category="ssh",
            title=f"SSH Version: OpenSSH {version}",
            description=f"OpenSSH version {version} detected.",
            severity="info",
        ))

        # CVE-2018-15473 user enumeration (< 7.7)
        try:
            major, minor = version.split(".")[:2]
            minor = re.match(r"(\d+)", minor).group(1)
            if int(major) < 7 or (int(major) == 7 and int(minor) < 7):
                session.add_finding(Finding(
                    category="ssh",
                    title="SSH User Enumeration (CVE-2018-15473)",
                    description=f"OpenSSH {version} < 7.7 is vulnerable to username enumeration.",
                    severity="medium",
                ))
        except (ValueError, AttributeError):
            pass

    # Auth methods
    auth_match = re.search(r"ssh-auth-methods.*?Supported.*?:\s*(.+)", content, re.IGNORECASE)
    if auth_match:
        methods = auth_match.group(1).strip()
        session.add_finding(Finding(
            category="ssh",
            title=f"SSH Auth Methods: {methods[:80]}",
            description=f"Supported authentication methods: {methods}",
            severity="info",
        ))


# ---------------------------------------------------------------------------
# LDAP Parser
# ---------------------------------------------------------------------------

def _parse_ldap(content: str, session: ReconSession, source: str) -> None:
    """Parse LDAP scan output."""
    lower = content.lower()

    if "anonymous" in lower and ("bind" in lower or "success" in lower):
        session.add_finding(Finding(
            category="ldap",
            title="LDAP Anonymous Bind",
            description="LDAP server allows anonymous binding.",
            severity="medium",
        ))

    # Base DN extraction
    dn_match = re.search(r"(?:namingContexts|rootDomainNamingContext|defaultNamingContext):\s*(.+)", content, re.IGNORECASE)
    if dn_match:
        base_dn = dn_match.group(1).strip()
        session.add_finding(Finding(
            category="ldap",
            title=f"LDAP Base DN: {base_dn[:80]}",
            description=f"LDAP base DN discovered: {base_dn}",
            severity="info",
            data={"base_dn": base_dn},
        ))


# ---------------------------------------------------------------------------
# RDP Parser
# ---------------------------------------------------------------------------

def _parse_rdp(content: str, session: ReconSession, source: str) -> None:
    """Parse RDP nmap output."""
    lower = content.lower()

    # NLA status
    if "nla" in lower:
        if "not enforced" in lower or "disabled" in lower:
            session.add_finding(Finding(
                category="rdp",
                title="RDP NLA Not Enforced",
                description="Network Level Authentication is not enforced for RDP.",
                severity="medium",
            ))

    # Hostname/domain from rdp-ntlm-info
    hostname_match = re.search(r"Target_Name:\s*(\S+)", content)
    if hostname_match:
        hostname = hostname_match.group(1)
        if not session.hostname:
            session.hostname = hostname

    dns_match = re.search(r"DNS_Domain_Name:\s*(\S+)", content)
    if dns_match:
        domain = dns_match.group(1)
        if not session.domain:
            session.domain = domain

    # BlueKeep hint
    if "bluekeep" in lower or "cve-2019-0708" in lower:
        sev = "critical" if "vulnerable" in lower else "high"
        session.add_finding(Finding(
            category="rdp",
            title="BlueKeep (CVE-2019-0708)",
            description="Target may be vulnerable to BlueKeep RDP vulnerability.",
            severity=sev,
        ))


# ---------------------------------------------------------------------------
# MySQL Parser
# ---------------------------------------------------------------------------

def _parse_mysql(content: str, session: ReconSession, source: str) -> None:
    """Parse MySQL scan output."""
    lower = content.lower()

    if "empty password" in lower or "without password" in lower:
        session.add_finding(Finding(
            category="mysql",
            title="MySQL Empty Root Password",
            description="MySQL root account has no password set.",
            severity="critical",
        ))
        session.add_credential(Credential(
            username="root",
            password="",
            source="mysql-empty-pw",
            valid=True,
        ))

    # Version
    version_match = re.search(r"MySQL\s+([\d.]+)", content, re.IGNORECASE)
    if version_match:
        session.add_finding(Finding(
            category="mysql",
            title=f"MySQL Version: {version_match.group(1)}",
            description=f"MySQL version {version_match.group(1)} detected.",
            severity="info",
        ))


# ---------------------------------------------------------------------------
# Redis Parser
# ---------------------------------------------------------------------------

def _parse_redis(content: str, session: ReconSession, source: str) -> None:
    """Parse Redis scan output."""
    lower = content.lower()

    if "redis_version" in lower or "connected_clients" in lower:
        session.add_finding(Finding(
            category="redis",
            title="Redis Unauthenticated Access",
            description="Redis server is accessible without authentication.",
            severity="high",
        ))

    version_match = re.search(r"redis_version:(\S+)", content)
    if version_match:
        session.add_finding(Finding(
            category="redis",
            title=f"Redis Version: {version_match.group(1)}",
            description=f"Redis version {version_match.group(1)} detected.",
            severity="info",
        ))


# ---------------------------------------------------------------------------
# NFS Parser
# ---------------------------------------------------------------------------

def _parse_nfs(content: str, session: ReconSession, source: str) -> None:
    """Parse NFS/showmount output."""
    # showmount -e format: /export  (everyone) or /export  10.0.0.0/24
    export_matches = re.findall(r"^(/\S+)\s+(.+)$", content, re.MULTILINE)
    if export_matches:
        exports = [f"{path} ({hosts.strip()})" for path, hosts in export_matches]
        world_readable = any("everyone" in h.lower() or "*" in h for _, h in export_matches)

        session.add_finding(Finding(
            category="nfs",
            title=f"NFS Exports ({len(exports)})",
            description=f"NFS exports found: {', '.join(exports[:10])}",
            severity="high" if world_readable else "medium",
            data={"exports": exports},
        ))


# ---------------------------------------------------------------------------
# Nmap TXT top-level parser
# ---------------------------------------------------------------------------

def _parse_nmap_txt(fpath: Path, session: ReconSession) -> None:
    """Parse top-level nmap .txt files for additional findings."""
    try:
        content = fpath.read_text(errors="replace")
    except (OSError, IOError) as e:
        Console.warning(f"Could not read {fpath.name}: {e}")
        return

    lower = content.lower()

    # OS detection from nmap output
    os_match = re.search(r"OS details?:\s*(.+)", content)
    if os_match:
        session.add_finding(Finding(
            category="nmap",
            title=f"OS Detection: {os_match.group(1).strip()[:80]}",
            description=f"Nmap OS detection: {os_match.group(1).strip()}",
            severity="info",
        ))

    # Service info hostname
    hostname_match = re.search(r"Service Info: Host:\s*(\S+)", content)
    if hostname_match and not session.hostname:
        session.hostname = hostname_match.group(1).rstrip(";")


# ---------------------------------------------------------------------------
# SNMP Parser
# ---------------------------------------------------------------------------

def _parse_snmp(content: str, session: ReconSession, source: str) -> None:
    """Parse SNMP scan output for findings."""
    lower = content.lower()

    # Check for public community access
    if "public" in lower and ("snmpv2" in lower or "sysdescr" in lower):
        session.add_finding(Finding(
            category="snmp",
            title="SNMP Public Community Accessible",
            description="SNMP responds to 'public' community string",
            severity="high",
        ))

    # System description
    sys_match = re.search(r"sysDescr\.0 = STRING: (.+)", content)
    if sys_match:
        session.add_finding(Finding(
            category="snmp",
            title=f"SNMP System: {sys_match.group(1).strip()[:80]}",
            description=f"System description via SNMP: {sys_match.group(1).strip()}",
            severity="info",
        ))

    # Running processes
    processes = re.findall(
        r'hrSWRunName\.\d+ = STRING: "?(.+?)"?\s*$', content, re.MULTILINE
    )
    if processes:
        unique = sorted(set(processes))
        session.add_finding(Finding(
            category="snmp",
            title=f"SNMP Processes ({len(unique)})",
            description=f"Running processes: {', '.join(unique[:10])}",
            severity="medium",
            data={"processes": unique[:50]},
        ))


# ---------------------------------------------------------------------------
# Java RMI Parser
# ---------------------------------------------------------------------------

def _parse_rmi(content: str, session: ReconSession, source: str) -> None:
    """Parse Java RMI scan output for findings."""
    if "rmi-dumpregistry" in content.lower():
        session.add_finding(Finding(
            category="rmi",
            title="Java RMI Registry Dump",
            description="RMI registry is accessible",
            severity="high",
        ))

    if "VULNERABLE" in content:
        session.add_finding(Finding(
            category="rmi",
            title="RMI Classloader Vulnerability",
            description="RMI classloader may allow remote code execution",
            severity="critical",
        ))
