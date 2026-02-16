"""
Report Generation Module

Generates reports in three formats:
  1. Markdown (.md)  — human-readable, main format
  2. HTML (.html)    — interactive dark-theme report
  3. PDF (.pdf)      — printable light-theme via xhtml2pdf
"""

import json
from datetime import datetime
from html import escape
from pathlib import Path

import re

from .base import ReconModule
from .config import Config, SERVICE_PORTS, WEB_PORTS, WORDLISTS
from .utils import Console, Finding, ReconSession, safe_write_file


class ReportGenerator(ReconModule):
    """
    Generate reports in Markdown, HTML, and PDF formats.

    Produces:
      - report.md   — readable Markdown (main format)
      - report.html — self-contained HTML with dark theme
      - report.pdf  — printable PDF via xhtml2pdf (optional)
    """

    MODULE_NAME = "Report"
    REQUIRED_TOOLS = []
    OUTPUT_SUBDIR = "report"

    # Files that are noise or already processed in other report sections
    _EXCLUDED_PATTERNS = [
        "autorecon_stdout.log",
        "autorecon_stderr.log",
        "_commands.log",
        "_manual_commands.txt",
        "_patterns.log",
        "scan-report.md",
    ]
    _EXCLUDED_PREFIXES = [
        "report.md/",
    ]

    # Human-readable display names for common scan output files
    _TOOL_NAMES: dict[str, str] = {
        "_quick_tcp_nmap.txt": "Nmap Quick Scan (Top Ports)",
        "_full_tcp_nmap.txt": "Nmap Full TCP Scan (All Ports)",
        "tcp_22_ssh_nmap.txt": "Nmap SSH Service Scan",
        "tcp_80_http_nmap.txt": "Nmap HTTP Service Scan",
        "tcp_80_http_nikto.txt": "Nikto Web Scanner",
        "tcp_80_http_feroxbuster_dirbuster.txt": "Feroxbuster Directory Enumeration",
        "tcp_80_http_whatweb.txt": "WhatWeb Technology Fingerprint",
        "tcp_80_http_curl.html": "Curl HTTP Response",
        "gobuster.txt": "Gobuster Directory Enumeration",
        "headers.txt": "HTTP Response Headers",
        "ssh_enum.txt": "SSH Banner & Algorithm Enumeration",
    }

    def __init__(self, config: Config, session: ReconSession):
        super().__init__(config, session)

        # Scan subdirectories to collect tool outputs from
        self._scan_dirs = [
            "nmap", "web", "linux", "windows", "ad", "services",
            "post_exploit", "autorecon",
            # AD multi-target structure
            "dc",
        ]
        # Dynamically add member_* directories for AD sessions
        if session.output_dir.is_dir():
            for d in sorted(session.output_dir.iterdir()):
                if d.is_dir() and d.name.startswith("member_"):
                    self._scan_dirs.append(d.name)

    def run(self) -> ReconSession:
        """Orchestrate report generation: Markdown + HTML + PDF."""
        Console.header(f"Report Generation: {self.target}")

        Console.info("Collecting tool outputs...")
        tool_outputs = self._collect_tool_outputs()

        # 1. Markdown (main format)
        Console.info("Building Markdown report...")
        md_content = self._build_markdown(tool_outputs)
        md_file = self.output_dir / "report.md"
        safe_write_file(md_file, md_content)
        Console.success(f"Markdown report written to {md_file}")

        # 2. HTML
        Console.info("Building HTML report...")
        html = self._build_html(tool_outputs)
        report_html = self.output_dir / "report.html"
        safe_write_file(report_html, html)
        Console.success(f"HTML report written to {report_html}")

        # 3. PDF (optional)
        if getattr(self.config, "generate_pdf", True):
            Console.info("Generating PDF report...")
            pdf_path = self._generate_pdf(report_html, tool_outputs)
            if pdf_path:
                Console.success(f"PDF report written to {pdf_path}")

        # Write summary JSON
        stats = self._get_statistics()
        summary_file = self.output_dir / "summary.json"
        safe_write_file(summary_file, json.dumps(stats, indent=2))
        Console.success(f"Summary JSON written to {summary_file}")

        self.session.add_note("Report generated (Markdown + HTML + PDF)")
        self.session.save()
        return self.session

    # ------------------------------------------------------------------
    # Data collection
    # ------------------------------------------------------------------

    @staticmethod
    def _clean_tool_output(rel_path: str, content: str) -> str:
        """Clean tool output to reduce noise, especially for nmap scans."""
        filename = Path(rel_path).name.lower()

        if "nmap" not in filename:
            return content

        lines = content.splitlines()
        cleaned: list[str] = []
        skip_fingerprint = False

        for i, line in enumerate(lines):
            # First line: shorten nmap command (remove full paths)
            if i == 0 and line.startswith("# Nmap"):
                # e.g. "# Nmap 7.94 scan initiated ... as: nmap -sV -sC ..."
                # Remove paths like /usr/bin/nmap -> nmap
                line = re.sub(r'/\S+/nmap\b', 'nmap', line)
                cleaned.append(line)
                continue

            # Skip adjust_timeouts2 debug lines
            if "adjust_timeouts2:" in line:
                continue

            # Skip OS fingerprint raw block (TCP/IP fingerprint: ... until blank line)
            if line.startswith("TCP/IP fingerprint:") or line.startswith("SF-Port"):
                skip_fingerprint = True
                continue
            if skip_fingerprint:
                # OS fingerprint lines start with OS: or are non-empty continuation
                if line.startswith("OS:") or line.startswith("SF:"):
                    continue
                if not line.strip():
                    skip_fingerprint = False
                    cleaned.append(line)
                    continue
                # Non-fingerprint line: stop skipping
                skip_fingerprint = False

            cleaned.append(line)

        return "\n".join(cleaned)

    def _collect_tool_outputs(self) -> dict[str, str]:
        """
        Read scan output files, filtering noise and internal logs.

        Returns dict mapping relative path -> full content.
        """
        outputs: dict[str, str] = {}
        base = self.session.output_dir

        for subdir_name in self._scan_dirs:
            subdir = base / subdir_name
            if not subdir.is_dir():
                continue
            for fpath in sorted(subdir.rglob("*")):
                if not fpath.is_file():
                    continue
                # Skip binary files
                if fpath.suffix in (".xml", ".png", ".jpg", ".pdf", ".gz", ".zip"):
                    continue
                rel = str(fpath.relative_to(base))
                filename = fpath.name

                # Filter out noise / internal files
                if filename in self._EXCLUDED_PATTERNS:
                    continue
                if any(rel.startswith(prefix) or f"/{prefix}" in rel
                       for prefix in self._EXCLUDED_PREFIXES):
                    continue
                # Skip AutoRecon-generated markdown reports in report.md/ dirs
                if "/report/" in rel and rel.endswith(".md"):
                    continue

                try:
                    content = fpath.read_text(errors="replace")
                    # Skip empty files
                    if not content.strip():
                        continue
                    outputs[rel] = self._clean_tool_output(rel, content)
                except Exception:
                    continue

        # Include recon.log (session log) if it exists
        log_file = base / "recon.log"
        if log_file.is_file():
            try:
                content = log_file.read_text(errors="replace")
                if content.strip():
                    outputs["recon.log"] = content
            except Exception:
                pass

        return outputs

    def _get_statistics(self) -> dict:
        """Compute summary statistics for the session."""
        severity_counts: dict[str, int] = {}
        for f in self.session.findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        risk = "info"
        if severity_counts.get("critical", 0) > 0:
            risk = "critical"
        elif severity_counts.get("high", 0) > 0:
            risk = "high"
        elif severity_counts.get("medium", 0) > 0:
            risk = "medium"
        elif severity_counts.get("low", 0) > 0:
            risk = "low"

        return {
            "target": self.target,
            "os_type": self.session.os_type,
            "hostname": self.session.hostname,
            "domain": self.session.domain,
            "is_ad": self.session.is_ad,
            "scan_mode": "full" if getattr(self.config, "full_scan", False) else "standard",
            "log_level": getattr(self.config, "log_level", "info"),
            "total_ports": len(self.session.ports),
            "total_findings": len(self.session.findings),
            "total_credentials": len(self.session.credentials),
            "severity_counts": severity_counts,
            "overall_risk": risk,
            "generated_at": datetime.now().isoformat(),
        }

    # ------------------------------------------------------------------
    # Helpers: tool output display names + grouping
    # ------------------------------------------------------------------

    def _get_tool_display_name(self, rel_path: str) -> str:
        """Map a relative file path to a human-readable display name."""
        filename = Path(rel_path).name
        if filename in self._TOOL_NAMES:
            return self._TOOL_NAMES[filename]
        # Fallback: filename without extension, underscores to spaces, title case
        stem = Path(filename).stem
        return stem.replace("_", " ").replace("-", " ").strip().title()

    def _group_tool_outputs(
        self, outputs: dict[str, str]
    ) -> list[tuple[str, list[tuple[str, str, str]]]]:
        """
        Group outputs by service/category.

        Returns [(group_name, [(rel_path, display_name, content), ...]), ...]
        """
        groups: dict[str, list[tuple[str, str, str]]] = {}
        group_order: list[str] = []

        for rel_path, content in outputs.items():
            filename = Path(rel_path).name
            display = self._get_tool_display_name(rel_path)

            # Determine group
            if rel_path == "recon.log":
                group = "Session Log"
            elif rel_path.startswith("dc/") or "/dc/" in rel_path:
                group = "DC Enumeration"
            elif re.match(r"member_[^/]+/", rel_path):
                # Extract member server name: member_10_10_10_2/... -> "Member Server: 10.10.10.2"
                member_dir = rel_path.split("/")[0]
                member_ip = member_dir.replace("member_", "").replace("_", ".")
                group = f"Member Server: {member_ip}"
            elif filename.startswith("_quick_tcp_nmap") or filename.startswith("_full_tcp_nmap"):
                group = "Port Scans"
            elif re.match(r"tcp_\d+_", filename):
                # Extract port and service: tcp_22_ssh_nmap.txt -> port 22, service ssh
                m = re.match(r"tcp_(\d+)_([a-zA-Z]+)", filename)
                if m:
                    port, svc = m.group(1), m.group(2)
                    group = f"Service: tcp/{port} — {svc.upper()}"
                else:
                    group = "Other Outputs"
            elif rel_path.startswith("services/") or "/services/" in rel_path:
                group = "Services Enumeration"
            elif rel_path.startswith("web/") or "/web/" in rel_path:
                group = "Web Enumeration"
            elif rel_path.startswith("linux/") or "/linux/" in rel_path:
                group = "Linux Enumeration"
            elif rel_path.startswith("windows/") or "/windows/" in rel_path:
                group = "Windows Enumeration"
            elif rel_path.startswith("ad/") or "/ad/" in rel_path:
                group = "Active Directory"
            else:
                group = "Other Outputs"

            if group not in groups:
                groups[group] = []
                group_order.append(group)
            groups[group].append((rel_path, display, content))

        # Sort: Port Scans first, then Service groups by port, then categories, then Other
        def sort_key(name: str) -> tuple[int, str]:
            if name == "Port Scans":
                return (0, "")
            if name.startswith("Service: tcp/"):
                # Extract port number for numeric sorting
                m = re.search(r"tcp/(\d+)", name)
                port = int(m.group(1)) if m else 99999
                return (1, f"{port:05d}")
            if name == "Web Enumeration":
                return (2, "a")
            if name == "Linux Enumeration":
                return (2, "b")
            if name == "Windows Enumeration":
                return (2, "c")
            if name == "Services Enumeration":
                return (2, "d")
            if name == "Active Directory":
                return (2, "e")
            if name == "DC Enumeration":
                return (2, "f")
            if name.startswith("Member Server:"):
                return (2, f"g-{name}")
            if name == "Session Log":
                return (4, "")
            return (3, name)

        sorted_groups = sorted(group_order, key=sort_key)
        return [(g, groups[g]) for g in sorted_groups]

    # ------------------------------------------------------------------
    # Helpers: per-service grouping + exploit playbook
    # ------------------------------------------------------------------

    def _group_findings_by_port(self) -> dict[int, list[Finding]]:
        """Group findings by port based on category -> SERVICE_PORTS mapping."""
        # Build reverse map: category -> list of ports
        cat_to_ports: dict[str, list[int]] = {}
        for svc, ports in SERVICE_PORTS.items():
            cat_to_ports[svc] = ports
        # Also map http/https to WEB_PORTS
        cat_to_ports["web"] = WEB_PORTS
        cat_to_ports["http"] = WEB_PORTS
        cat_to_ports["https"] = [443, 8443]

        open_ports = {p.port for p in self.session.ports}
        grouped: dict[int, list[Finding]] = {p.port: [] for p in self.session.ports}
        ungrouped: list[Finding] = []

        for f in self.session.findings:
            cat = f.category.lower()
            matched = False
            if cat in cat_to_ports:
                for port_num in cat_to_ports[cat]:
                    if port_num in open_ports:
                        grouped[port_num].append(f)
                        matched = True
            if not matched:
                # Try to match by title containing a port number
                port_match = re.search(r'\bport\s*(\d+)\b', f.title.lower())
                if port_match:
                    pnum = int(port_match.group(1))
                    if pnum in grouped:
                        grouped[pnum].append(f)
                        matched = True
                if not matched:
                    ungrouped.append(f)

        return grouped

    def _build_exploit_playbook(self) -> list[dict]:
        """
        Build prioritized exploit playbook with ready-to-run commands.

        Returns list of dicts: {priority, title, description, commands: [str]}
        """
        playbook: list[dict] = []
        titles_lower = {f.title.lower() for f in self.session.findings}
        categories = {f.category.lower() for f in self.session.findings}
        open_ports = self.session.get_open_ports()
        target = self.target

        # --- Priority 1: Direct exploits ---

        # Valid credentials -> immediate login
        valid_creds = [c for c in self.session.credentials if c.valid]
        for cred in valid_creds:
            if 22 in open_ports:
                cmd = f"ssh {cred.username}@{target}"
                if cred.password:
                    cmd = f"sshpass -p '{cred.password}' ssh {cred.username}@{target}"
                playbook.append({
                    "priority": 1, "title": f"SSH Login ({cred.username})",
                    "description": f"Valid credential found — direct SSH access.",
                    "commands": [cmd],
                })
            if 5985 in open_ports:
                playbook.append({
                    "priority": 1, "title": f"WinRM Login ({cred.username})",
                    "description": "Valid credential found — WinRM access.",
                    "commands": [f"evil-winrm -i {target} -u '{cred.username}' -p '{cred.password}'"],
                })

        # MySQL empty password
        if any("mysql empty" in t for t in titles_lower):
            playbook.append({
                "priority": 1, "title": "MySQL Empty Root Password",
                "description": "MySQL root has no password set.",
                "commands": [f"mysql -h {target} -u root"],
            })

        # Redis unauthenticated
        if any("redis unauth" in t for t in titles_lower):
            playbook.append({
                "priority": 1, "title": "Redis Unauthenticated Access",
                "description": "Redis accepts connections without auth — potential RCE.",
                "commands": [
                    f"redis-cli -h {target} INFO",
                    f"redis-cli -h {target} CONFIG GET dir",
                ],
            })

        # SSRF/LFI vector via URL input form
        ssrf_findings = [f for f in self.session.findings if "ssrf" in f.title.lower() or "url input" in f.title.lower()]
        for f in ssrf_findings:
            params = f.data.get("parameters", ["site"])
            param = params[0] if params else "site"
            playbook.append({
                "priority": 1, "title": "SSRF/LFI via Web Form",
                "description": f"URL input parameter '{param}' — test for SSRF and LFI.",
                "commands": [
                    f"curl -s -X POST http://{target}/ -d '{param}=file:///etc/passwd'",
                    f"curl -s -X POST http://{target}/ -d '{param}=http://127.0.0.1/'",
                    f"curl -s -X POST http://{target}/ -d '{param}=file:///proc/self/cmdline'",
                ],
            })

        # vsftpd 2.3.4 backdoor
        if any("vsftpd 2.3.4" in t for t in titles_lower):
            playbook.append({
                "priority": 1, "title": "vsftpd 2.3.4 Backdoor (CVE-2011-2523)",
                "description": "Known backdoor — trigger with :) in username.",
                "commands": [f"nmap --script ftp-vsftpd-backdoor -p 21 {target}"],
            })

        # EternalBlue
        if any("ms17-010" in t or "eternalblue" in t for t in titles_lower):
            playbook.append({
                "priority": 1, "title": "EternalBlue (MS17-010)",
                "description": "SMB exploit for remote code execution.",
                "commands": [
                    f"nmap --script smb-vuln-ms17-010 -p 445 {target}",
                    f"msfconsole -q -x 'use exploit/windows/smb/ms17_010_eternalblue; set RHOSTS {target}; run'",
                ],
            })

        # --- Priority 2: Needs investigation ---

        # SSH password auth -> brute force
        if 22 in open_ports and any("password" in t for t in titles_lower if "ssh" in t):
            users_wl = WORDLISTS.get("users_common", "/usr/share/wordlists/seclists/Usernames/top-usernames-shortlist.txt")
            pass_wl = WORDLISTS.get("passwords_rockyou", "/usr/share/wordlists/rockyou.txt")
            playbook.append({
                "priority": 2, "title": "SSH Brute Force",
                "description": "SSH password auth enabled — attempt brute force.",
                "commands": [
                    f"hydra -L {users_wl} -P {pass_wl} ssh://{target} -t 4",
                ],
            })

        # FTP anonymous
        if any("ftp anonymous" in t for t in titles_lower):
            playbook.append({
                "priority": 2, "title": "FTP Anonymous Access",
                "description": "FTP allows anonymous login — enumerate files.",
                "commands": [
                    f"ftp {target}  # login: anonymous / anonymous@",
                    f"wget -r ftp://anonymous:anonymous@{target}/",
                ],
            })

        # SMB anonymous
        if any("smb anonymous" in t for t in titles_lower):
            playbook.append({
                "priority": 2, "title": "SMB Anonymous Access",
                "description": "SMB allows guest/anonymous access — enumerate shares.",
                "commands": [
                    f"smbclient -L //{target}/ -N",
                    f"smbmap -H {target} -u '' -p ''",
                ],
            })

        # NFS exports
        if any("nfs export" in t for t in titles_lower):
            playbook.append({
                "priority": 2, "title": "NFS Exports",
                "description": "NFS shares available — mount and investigate.",
                "commands": [
                    f"showmount -e {target}",
                    f"mkdir -p /tmp/nfs_mount && mount -t nfs {target}:/ /tmp/nfs_mount",
                ],
            })

        # SUID binaries
        if any("suid" in t for t in titles_lower):
            playbook.append({
                "priority": 2, "title": "SUID Privilege Escalation",
                "description": "SUID binaries found — check GTFOBins.",
                "commands": [
                    "# On target: find / -perm -4000 -type f 2>/dev/null",
                    "# Check each binary at https://gtfobins.github.io/",
                ],
            })

        # PHP backend -> LFI test
        if any("php" in t.lower() for t in titles_lower) or any("php" in f.category.lower() for f in self.session.findings):
            playbook.append({
                "priority": 2, "title": "PHP LFI/RFI Test",
                "description": "PHP backend detected — test for Local File Inclusion.",
                "commands": [
                    f"curl -s 'http://{target}/index.php?page=../../../etc/passwd'",
                    f"curl -s 'http://{target}/index.php?page=php://filter/convert.base64-encode/resource=index'",
                ],
            })

        # Outdated Apache
        outdated_findings = [f for f in self.session.findings if "outdated" in f.title.lower()]
        for f in outdated_findings:
            playbook.append({
                "priority": 2, "title": f"Outdated Software: {f.title[:60]}",
                "description": f.description[:120],
                "commands": [
                    f"searchsploit {f.title.split(':')[-1].strip()[:40] if ':' in f.title else f.title[:40]}",
                ],
            })

        # --- Priority 3: Information gathering ---

        # Interesting paths / directories
        path_findings = [f for f in self.session.findings if f.data.get("paths")]
        for f in path_findings:
            paths = f.data["paths"][:5]
            cmds = []
            for p in paths:
                url = p if p.startswith("http") else f"http://{target}{p}"
                cmds.append(f"curl -s {url}")
            if cmds:
                playbook.append({
                    "priority": 3, "title": f"Investigate: {f.title[:50]}",
                    "description": f"Discovered paths need manual investigation.",
                    "commands": cmds,
                })

        # Zone transfer
        if any("zone transfer" in t for t in titles_lower):
            hostname = self.session.hostname or target
            playbook.append({
                "priority": 3, "title": "DNS Zone Transfer Analysis",
                "description": "Zone transfer data available — review for hidden hosts.",
                "commands": [f"dig axfr @{target} {hostname}"],
            })

        # BlueKeep
        if 3389 in open_ports:
            playbook.append({
                "priority": 3, "title": "RDP Enumeration",
                "description": "RDP is open — check for BlueKeep and NLA bypass.",
                "commands": [
                    f"nmap --script rdp-vuln-ms12-020,rdp-ntlm-info -p 3389 {target}",
                ],
            })

        # Add next_steps that aren't already covered
        covered_cmds = set()
        for entry in playbook:
            for cmd in entry["commands"]:
                covered_cmds.add(cmd.strip())
        for step in self.session.next_steps:
            if step.strip() not in covered_cmds:
                playbook.append({
                    "priority": 3, "title": "Manual Command (AutoRecon)",
                    "description": step[:120],
                    "commands": [step],
                })

        # --- Recon System commands (mapped to recon phases) ---
        self._add_recon_commands(playbook, valid_creds)

        # Sort by priority
        playbook.sort(key=lambda x: x["priority"])
        return playbook

    def _add_recon_commands(self, playbook: list[dict], valid_creds: list):
        """
        Add recon system commands to the playbook, mapped to recon phases.

        Phase 1: Initial / Full Scan
        Phase 2: OS-specific enumeration (Linux / Windows)
        Phase 3: Web enumeration (per port)
        Phase 4: AD enumeration (domain enum, attacks, credential propagation)
        Phase 5: Services / Post-Exploit
        """
        target = self.target
        session_dir = self.session.output_dir.name
        open_ports = self.session.get_open_ports()
        finding_cats = {f.category.lower() for f in self.session.findings}
        domain = self.session.domain or ""

        # ── Phase 1: Full Scan ────────────────────────────────────────
        if not getattr(self.config, "full_scan", False):
            playbook.append({
                "priority": 3,
                "title": "Recon Phase 1: Re-run with Full Scan",
                "description": "Full scan uses larger wordlists, UDP top 100, VHost enumeration, Nikto, feroxbuster.",
                "commands": [
                    f"python recon_system.py -t {target} --full --batch --resume {session_dir}",
                ],
            })

        # ── Phase 2: OS-specific recon ────────────────────────────────
        linux_cats = {"ssh", "ftp", "nfs", "smtp", "dns", "mysql", "redis", "mongodb", "postgresql"}
        windows_cats = {"smb", "rpc", "winrm", "mssql", "rdp"}
        is_windows = self.session.os_type == "windows" or any(p in open_ports for p in [135, 139, 445])
        is_linux = self.session.os_type == "linux" or (not is_windows and self.session.os_type == "unknown")

        if is_linux and not (linux_cats & finding_cats):
            playbook.append({
                "priority": 2,
                "title": "Recon Phase 2: Linux Enumeration",
                "description": "Enumerate SSH, FTP, NFS, SMTP, DNS, MySQL, Redis, PostgreSQL, MongoDB.",
                "commands": [
                    f"python recon_system.py -t {target} -m linux --batch --resume {session_dir}",
                ],
            })

        if is_windows and not (windows_cats & finding_cats):
            playbook.append({
                "priority": 2,
                "title": "Recon Phase 2: Windows Enumeration",
                "description": "Enumerate SMB shares/users, RPC, WinRM, MSSQL, RDP.",
                "commands": [
                    f"python recon_system.py -t {target} -m windows --batch --resume {session_dir}",
                ],
            })

        # ── Phase 3: Web enumeration (per port) ──────────────────────
        web_ports_open = [p for p in open_ports if p in WEB_PORTS]
        if web_ports_open and "web" not in finding_cats:
            port_str = ", ".join(str(p) for p in web_ports_open)
            playbook.append({
                "priority": 2,
                "title": f"Recon Phase 3: Web Enumeration (ports {port_str})",
                "description": "Directory brute-force, technology fingerprint, form/input discovery, CMS detection.",
                "commands": [
                    f"python recon_system.py -t {target} -m web --batch --resume {session_dir}",
                ],
            })
        elif web_ports_open and "web" in finding_cats and not getattr(self.config, "full_scan", False):
            # Web was done but not in full mode
            port_str = ", ".join(str(p) for p in web_ports_open)
            playbook.append({
                "priority": 3,
                "title": f"Recon Phase 3: Deep Web Scan (ports {port_str})",
                "description": "Re-run web module with --full for feroxbuster, VHost enum, Nikto, large wordlists.",
                "commands": [
                    f"python recon_system.py -t {target} -m web --full --batch --resume {session_dir}",
                ],
            })

        # ── Phase 4: Active Directory ─────────────────────────────────
        ad_indicator_ports = {88, 389, 636, 3268, 3269}
        is_ad_env = self.session.is_ad or domain or (ad_indicator_ports & set(open_ports))

        if is_ad_env:
            ad_cats = {"ldap", "kerberos", "ad", "bloodhound"}
            dc_ip = target  # DC is typically the primary target in AD mode

            # 4a: Basic domain enumeration (anonymous / null)
            if not (ad_cats & finding_cats):
                domain_flag = f" --domain {domain}" if domain else ""
                playbook.append({
                    "priority": 2,
                    "title": "Recon Phase 4a: AD Domain Enumeration",
                    "description": f"LDAP anonymous enum, RPC null session, DNS, user discovery for {domain or 'unknown domain'}.",
                    "commands": [
                        f"python ad_system.py --dc {dc_ip}{domain_flag} -m enum --batch",
                        f"python ad_system.py --dc {dc_ip}{domain_flag} -m users --batch",
                    ],
                })

            # 4b: AS-REP Roasting (no creds needed)
            if domain and "asrep" not in " ".join(f.title.lower() for f in self.session.findings):
                playbook.append({
                    "priority": 2,
                    "title": "Recon Phase 4b: AS-REP Roasting",
                    "description": f"Find accounts without Kerberos pre-authentication in {domain}.",
                    "commands": [
                        f"python ad_system.py --dc {dc_ip} --domain {domain} -m asrep --batch",
                        "# Crack hashes: hashcat -m 18200 asrep_hashes.txt /usr/share/wordlists/rockyou.txt",
                    ],
                })

            # 4c: With valid creds — Kerberoast + BloodHound
            ad_cred = next(
                (c for c in valid_creds if c.username and (c.password or c.hash)),
                None,
            )
            if ad_cred and domain:
                if ad_cred.password:
                    auth = f"-u {ad_cred.username} --password '{ad_cred.password}'"
                else:
                    auth = f"-u {ad_cred.username} --hash '{ad_cred.hash}'"

                kerberoast_done = any("kerberoast" in f.title.lower() for f in self.session.findings)
                bloodhound_done = any("bloodhound" in f.title.lower() for f in self.session.findings)

                if not kerberoast_done:
                    playbook.append({
                        "priority": 1,
                        "title": f"Recon Phase 4c: Kerberoasting ({ad_cred.username})",
                        "description": "Extract service ticket hashes for offline cracking.",
                        "commands": [
                            f"python ad_system.py --dc {dc_ip} --domain {domain} -m kerberoast {auth} --batch",
                            "# Crack: hashcat -m 13100 kerberoast_hashes.txt /usr/share/wordlists/rockyou.txt",
                        ],
                    })

                if not bloodhound_done:
                    playbook.append({
                        "priority": 1,
                        "title": f"Recon Phase 4c: BloodHound Collection ({ad_cred.username})",
                        "description": "Collect AD graph data for attack path analysis.",
                        "commands": [
                            f"python ad_system.py --dc {dc_ip} --domain {domain} -m bloodhound {auth} --batch",
                            "# Import: bloodhound-python or upload ZIP to BloodHound GUI",
                        ],
                    })

            # 4d: Password spray (needs user list)
            users_file = self.session.output_dir / "ad" / "valid_users.txt"
            if domain and users_file.exists():
                domain_prefix = domain.split(".")[0].capitalize()
                playbook.append({
                    "priority": 2,
                    "title": "Recon Phase 4d: Password Spray",
                    "description": f"Spray common passwords against discovered {domain} users.",
                    "commands": [
                        f"python ad_system.py --dc {dc_ip} --domain {domain} -m spray --password 'Password1' --batch",
                        f"python ad_system.py --dc {dc_ip} --domain {domain} -m spray --password '{domain_prefix}1' --batch",
                        f"python ad_system.py --dc {dc_ip} --domain {domain} -m spray --password 'Welcome1' --batch",
                        f"python ad_system.py --dc {dc_ip} --domain {domain} -m spray --password 'Season+Year (e.g. Winter2025)' --batch",
                    ],
                })

            # 4e: Full AD workflow with member servers (if creds + multi-target)
            if ad_cred and domain:
                playbook.append({
                    "priority": 2,
                    "title": "Recon Phase 4e: Full AD Workflow (multi-target)",
                    "description": "Complete AD recon: DC scan, domain enum, attacks, credential propagation to member servers.",
                    "commands": [
                        f"python ad_system.py --dc {dc_ip} --domain {domain} {auth} --full --batch",
                        f"# With member servers:",
                        f"# python ad_system.py --dc {dc_ip} --domain {domain} --targets <IP2>,<IP3> {auth} --full --batch",
                    ],
                })

        # ── Phase 5: Services + Post-Exploit ──────────────────────────
        # Non-standard service enumeration
        common_ports = set()
        for ports_list in SERVICE_PORTS.values():
            common_ports.update(ports_list)
        common_ports.update(WEB_PORTS)
        unusual_ports = [p for p in open_ports if p not in common_ports]
        if unusual_ports:
            port_str = ", ".join(str(p) for p in unusual_ports[:10])
            playbook.append({
                "priority": 3,
                "title": f"Recon Phase 5: Service Enumeration (ports {port_str})",
                "description": "Enumerate non-standard services (SNMP, Docker, Elasticsearch, etc.).",
                "commands": [
                    f"python recon_system.py -t {target} -m services --batch --resume {session_dir}",
                ],
            })

        # Post-exploitation — suggest when shell access is likely
        has_shell_access = valid_creds and (22 in open_ports or 5985 in open_ports or 5986 in open_ports)
        post_exploit_cats = {"privesc", "post_exploit", "post-exploit"}
        if has_shell_access and not (post_exploit_cats & finding_cats):
            cred = valid_creds[0]
            shell_cmds = []
            if 22 in open_ports:
                shell_cmds.append(
                    f"python recon_system.py -t {target} -m post_exploit --batch --resume {session_dir}"
                    f" -u {cred.username} --password '{cred.password}' --shell-type ssh"
                )
            if 5985 in open_ports or 5986 in open_ports:
                shell_cmds.append(
                    f"python recon_system.py -t {target} -m post_exploit --batch --resume {session_dir}"
                    f" -u {cred.username} --password '{cred.password}' --shell-type winrm"
                )
            playbook.append({
                "priority": 2,
                "title": "Recon Phase 5: Post-Exploitation Enumeration",
                "description": "Automated privilege escalation checks, credential harvesting, persistence opportunities.",
                "commands": shell_cmds,
            })

        # Report regeneration (always useful as last step)
        playbook.append({
            "priority": 3,
            "title": "Recon: Regenerate Report",
            "description": "Re-generate report after additional enumeration or exploitation.",
            "commands": [
                f"python recon_system.py --resume {session_dir} -m report --batch",
            ],
        })

    # ------------------------------------------------------------------
    # Markdown builder
    # ------------------------------------------------------------------

    def _build_markdown(self, tool_outputs: dict[str, str]) -> str:
        """Build a complete Markdown report with full technical detail."""
        generated = datetime.now().strftime("%Y-%m-%d %H:%M")
        lines: list[str] = []

        # Header
        lines.append(f"# Recon Report — {self.target}")
        lines.append(f"> Generated: {generated} | OS: {self.session.os_type}")
        if self.session.hostname:
            lines.append(f"> Hostname: {self.session.hostname}")
        if self.session.domain:
            lines.append(f"> Domain: {self.session.domain}")
        lines.append("")

        # --- 1. Target Profile ---
        lines.append("## 1. Target Profile")
        lines.append("")
        lines.append(f"- **IP:** {self.target}")
        lines.append(f"- **OS:** {self.session.os_type}")
        if self.session.hostname:
            lines.append(f"- **Hostname:** {self.session.hostname}")
        if self.session.domain:
            lines.append(f"- **Domain:** {self.session.domain}")
        if self.session.is_ad:
            lines.append("- **Environment:** Active Directory")
        scan_mode = "Full Scan" if getattr(self.config, "full_scan", False) else "Standard"
        lines.append(f"- **Scan Mode:** {scan_mode}")
        # OS detection findings
        for f in self.session.findings:
            if f.category == "nmap" and "os detection" in f.title.lower():
                lines.append(f"- **OS Detail:** {f.description}")
        lines.append("")

        # --- 2. Attack Surface (per-service breakdown) ---
        lines.append("## 2. Attack Surface")
        lines.append("")
        if self.session.ports:
            grouped = self._group_findings_by_port()
            for p in sorted(self.session.ports, key=lambda x: x.port):
                product_version = f"{p.product} {p.version}".strip() or "unknown"
                lines.append(f"### Port {p.port}/{p.protocol} — {p.service} ({product_version})")
                lines.append("")
                port_findings = grouped.get(p.port, [])
                if port_findings:
                    for f in port_findings:
                        sev_tag = f"[{f.severity.upper()}]" if f.severity != "info" else "[INFO]"
                        lines.append(f"- {sev_tag} **{f.title}** — {f.description}")
                        if f.data:
                            for k, v in f.data.items():
                                if isinstance(v, list):
                                    lines.append(f"  - {k}: {', '.join(str(i) for i in v[:10])}")
                                else:
                                    lines.append(f"  - {k}: {v}")
                else:
                    lines.append("- No specific findings for this service.")
                lines.append("")
        else:
            lines.append("No ports discovered.")
            lines.append("")

        # --- 4. Web Application Analysis ---
        web_findings = [f for f in self.session.findings if f.category == "web"]
        if web_findings:
            lines.append("## 3. Web Application Analysis")
            lines.append("")
            # Technologies
            tech_findings = [f for f in web_findings if f.data.get("technologies")]
            if tech_findings:
                all_techs = []
                for f in tech_findings:
                    all_techs.extend(f.data["technologies"])
                lines.append(f"**Technologies:** {', '.join(set(all_techs))}")
                lines.append("")
            # Hostnames
            if self.session.hostname:
                lines.append(f"**Hostname:** {self.session.hostname}")
                if self.session.domain:
                    lines.append(f" | **Domain:** {self.session.domain}")
                lines.append("")
            # Forms / Inputs
            form_findings = [f for f in web_findings if "form" in f.title.lower() or "ssrf" in f.title.lower()]
            if form_findings:
                lines.append("**Forms / Input Vectors:**")
                for f in form_findings:
                    lines.append(f"- {f.title}: {f.description}")
                lines.append("")
            # Discovered paths
            path_findings = [f for f in web_findings if f.data.get("paths")]
            if path_findings:
                lines.append("**Discovered Paths:**")
                for f in path_findings:
                    for path in f.data["paths"][:15]:
                        lines.append(f"- `{path}`")
                lines.append("")
            # All other web findings
            other_web = [f for f in web_findings if f not in tech_findings and f not in form_findings and f not in path_findings]
            if other_web:
                for f in other_web:
                    lines.append(f"- **{f.title}** — {f.description}")
                lines.append("")

        # --- 4. Vulnerability Assessment (Findings by severity) ---
        lines.append("## 4. Vulnerability Assessment")
        lines.append("")
        if self.session.findings:
            severity_order = ["critical", "high", "medium", "low", "info"]
            sev_grouped: dict[str, list] = {s: [] for s in severity_order}
            for f in self.session.findings:
                bucket = f.severity if f.severity in sev_grouped else "info"
                sev_grouped[bucket].append(f)

            for sev_level in severity_order:
                if not sev_grouped[sev_level]:
                    continue
                lines.append(f"### {sev_level.upper()}")
                lines.append("")
                for f in sev_grouped[sev_level]:
                    lines.append(f"- **[{f.category}] {f.title}** — {f.description}")
                    if f.data:
                        for k, v in f.data.items():
                            if isinstance(v, list):
                                lines.append(f"  - {k}: {', '.join(str(i) for i in v[:15])}")
                            else:
                                lines.append(f"  - {k}: {v}")
                lines.append("")
        else:
            lines.append("No findings recorded.")
            lines.append("")

        # --- 5. Credentials ---
        lines.append("## 5. Credentials")
        lines.append("")
        if self.session.credentials:
            lines.append("| Username | Password | Hash | Domain | Source | Status |")
            lines.append("|----------|----------|------|--------|--------|--------|")
            for c in self.session.credentials:
                pwd = "***" if c.password else "-"
                hash_display = c.hash[:20] + "..." if c.hash and len(c.hash) > 20 else (c.hash or "-")
                domain = c.domain or "-"
                status = "valid" if c.valid else "unverified"
                lines.append(f"| {c.username} | {pwd} | {hash_display} | {domain} | {c.source} | {status} |")
        else:
            lines.append("No credentials discovered.")
        lines.append("")

        # --- 6. Exploitation Playbook ---
        lines.append("## 6. Exploitation Playbook")
        lines.append("")
        playbook = self._build_exploit_playbook()
        if playbook:
            priority_labels = {1: "Direct Exploit", 2: "Needs Investigation", 3: "Info Gathering"}
            current_prio = None
            for entry in playbook:
                if entry["priority"] != current_prio:
                    current_prio = entry["priority"]
                    lines.append(f"### Priority {current_prio} — {priority_labels.get(current_prio, 'Other')}")
                    lines.append("")
                lines.append(f"**{entry['title']}**")
                lines.append(f"> {entry['description']}")
                lines.append("```bash")
                for cmd in entry["commands"]:
                    lines.append(cmd)
                lines.append("```")
                lines.append("")
        else:
            lines.append("No exploit paths identified.")
            lines.append("")

        # --- 7. Tool Outputs (grouped, full content) ---
        if tool_outputs:
            lines.append("## 7. Tool Outputs")
            lines.append("")
            grouped = self._group_tool_outputs(tool_outputs)
            for group_name, entries in grouped:
                lines.append(f"### {group_name}")
                lines.append("")
                for rel_path, display_name, content in entries:
                    lines.append(f"<details><summary>{display_name} ({Path(rel_path).name})</summary>")
                    lines.append("")
                    lines.append("```")
                    lines.append(content)
                    lines.append("```")
                    lines.append("</details>")
                    lines.append("")

        return "\n".join(lines)

    # ------------------------------------------------------------------
    # PDF generation
    # ------------------------------------------------------------------

    def _generate_pdf(self, html_path: Path, tool_outputs: dict[str, str]) -> Path | None:
        """Generate PDF using a clean, xhtml2pdf-compatible HTML document."""
        try:
            from xhtml2pdf import pisa
        except ImportError:
            Console.warning("xhtml2pdf not installed — PDF skipped.")
            Console.warning("Install: pip install xhtml2pdf  OR  sudo apt install python3-xhtml2pdf")
            return None

        pdf_path = html_path.with_suffix(".pdf")
        html_for_pdf = self._build_pdf_html(tool_outputs)

        try:
            with open(pdf_path, "wb") as pdf_file:
                status = pisa.CreatePDF(html_for_pdf, dest=pdf_file)
            if status.err:
                Console.error("PDF generation failed (xhtml2pdf reported errors)")
                return None
            return pdf_path
        except Exception as e:
            Console.error(f"PDF generation failed: {e}")
            return None

    def _build_pdf_html(self, tool_outputs: dict[str, str]) -> str:
        """Build a clean, xhtml2pdf-compatible HTML document (light theme)."""
        generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        sev_colors = {"critical": "#cc0000", "high": "#cc6600", "medium": "#cc9900", "low": "#3366cc", "info": "#888"}

        os_info = escape(self.session.os_type)
        if self.session.hostname:
            os_info += f" ({escape(self.session.hostname)})"
        if self.session.domain:
            os_info += f" &mdash; {escape(self.session.domain)}"

        # --- 1. Target Profile ---
        target_profile = f"""<h2>1. Target Profile</h2>
<table>
<tr><th>Property</th><th>Value</th></tr>
<tr><td>IP Address</td><td>{escape(self.target)}</td></tr>
<tr><td>OS Type</td><td>{escape(self.session.os_type)}</td></tr>
<tr><td>Hostname</td><td>{escape(self.session.hostname) or '<em>unknown</em>'}</td></tr>
<tr><td>Domain</td><td>{escape(self.session.domain) or '<em>unknown</em>'}</td></tr>
<tr><td>Active Directory</td><td>{'Yes' if self.session.is_ad else 'No'}</td></tr>
<tr><td>Scan Mode</td><td>{'Full Scan' if getattr(self.config, 'full_scan', False) else 'Standard'}</td></tr>
</table>\n"""
        # OS detection details
        os_findings = [f for f in self.session.findings if f.category == "nmap" and "os detection" in f.title.lower()]
        if os_findings:
            target_profile += '<p style="color:#555;font-size:8pt">'
            for f in os_findings:
                target_profile += f"OS Detail: {escape(f.description)}<br/>"
            target_profile += "</p>\n"

        # --- 2. Attack Surface (per-service breakdown) ---
        attack_surface = '<h2>2. Attack Surface</h2>\n'
        if self.session.ports:
            grouped = self._group_findings_by_port()
            for p in sorted(self.session.ports, key=lambda x: x.port):
                product_version = f"{p.product} {p.version}".strip() or "unknown"
                attack_surface += (
                    f'<h3 style="color:#0066cc">Port {p.port}/{escape(p.protocol)} &mdash; '
                    f'{escape(p.service)} ({escape(product_version)})</h3>\n'
                )
                port_findings = grouped.get(p.port, [])
                if port_findings:
                    for f in port_findings:
                        color = sev_colors.get(f.severity, "#888")
                        attack_surface += (
                            f'<p style="margin:3px 0;border-left:3px solid {color};padding-left:8px;font-size:8pt">'
                            f'<b>[{escape(f.severity.upper())}] {escape(f.title)}</b><br/>'
                            f'<span style="color:#555">{escape(f.description)}</span>'
                        )
                        if f.data:
                            data_items = ", ".join(
                                f"{escape(str(k))}: {escape(str(v)[:80])}" for k, v in f.data.items()
                            )
                            attack_surface += f'<br/><span style="color:#777;font-size:7pt">Data: {data_items}</span>'
                        attack_surface += "</p>\n"
                else:
                    attack_surface += '<p style="color:#999;font-size:8pt">No specific findings.</p>\n'
        else:
            attack_surface += "<p>No ports discovered.</p>\n"

        # --- 4. Web Application Analysis ---
        web_analysis = ""
        web_findings = [f for f in self.session.findings if f.category == "web"]
        if web_findings:
            web_analysis = '<h2>3. Web Application Analysis</h2>\n'

            # Technologies
            all_techs: list[str] = []
            for f in web_findings:
                all_techs.extend(f.data.get("technologies", []))
            if all_techs:
                web_analysis += f'<p><b>Technologies:</b> {escape(", ".join(set(all_techs)))}</p>\n'

            # Hostnames
            if self.session.hostname:
                web_analysis += f'<p><b>Hostname:</b> {escape(self.session.hostname)}'
                if self.session.domain:
                    web_analysis += f' | <b>Domain:</b> {escape(self.session.domain)}'
                web_analysis += '</p>\n'

            # Forms / SSRF vectors
            form_findings = [f for f in web_findings if "form" in f.title.lower() or "ssrf" in f.title.lower()]
            if form_findings:
                web_analysis += '<p><b>Forms / Input Vectors:</b></p>\n<ul>\n'
                for f in form_findings:
                    web_analysis += f'<li><b>{escape(f.title)}</b>: {escape(f.description)}</li>\n'
                web_analysis += '</ul>\n'

            # Discovered paths
            path_findings = [f for f in web_findings if f.data.get("paths")]
            if path_findings:
                web_analysis += '<p><b>Discovered Paths:</b></p>\n<ul>\n'
                for f in path_findings:
                    for path in f.data["paths"][:10]:
                        web_analysis += f'<li><code>{escape(str(path))}</code></li>\n'
                web_analysis += '</ul>\n'

            # Remaining web findings
            shown = set(id(f) for f in form_findings + path_findings + [f for f in web_findings if f.data.get("technologies")])
            other_web = [f for f in web_findings if id(f) not in shown]
            for f in other_web:
                color = sev_colors.get(f.severity, "#888")
                web_analysis += (
                    f'<p style="margin:3px 0;border-left:3px solid {color};padding-left:8px;font-size:8pt">'
                    f'<b>{escape(f.title)}</b>: {escape(f.description)}</p>\n'
                )

        # --- 4. Findings by severity ---
        findings_html = ""
        severity_order = ["critical", "high", "medium", "low", "info"]
        sev_grouped: dict[str, list] = {s: [] for s in severity_order}
        for f in self.session.findings:
            bucket = f.severity if f.severity in sev_grouped else "info"
            sev_grouped[bucket].append(f)
        for sv in severity_order:
            if not sev_grouped[sv]:
                continue
            findings_html += f'<h3 style="color:{sev_colors[sv]}">{sv.upper()}</h3>\n'
            for f in sev_grouped[sv]:
                findings_html += (
                    f'<p style="margin:4px 0;border-left:3px solid {sev_colors[sv]};padding-left:8px">'
                    f'<b>[{escape(f.category)}] {escape(f.title)}</b><br/>'
                    f'<span style="color:#555">{escape(f.description)}</span>'
                )
                if f.data:
                    data_items = ", ".join(
                        f"{escape(str(k))}: {escape(str(v)[:80])}" for k, v in f.data.items()
                    )
                    findings_html += f'<br/><span style="color:#777;font-size:7pt">Data: {data_items}</span>'
                findings_html += "</p>\n"

        # --- 5. Credentials ---
        cred_rows = ""
        for c in self.session.credentials:
            status = "valid" if c.valid else "unverified"
            pwd = "***" if c.password else "-"
            h = escape(c.hash[:20] + "...") if c.hash and len(c.hash) > 20 else escape(c.hash) if c.hash else "-"
            cred_rows += (
                f"<tr><td>{escape(c.username)}</td><td>{pwd}</td><td>{h}</td>"
                f"<td>{escape(c.domain) or '-'}</td><td>{escape(c.source)}</td>"
                f"<td>{status}</td></tr>\n"
            )

        # --- 6. Exploitation Playbook ---
        playbook = self._build_exploit_playbook()
        playbook_html = ""
        if playbook:
            priority_labels = {1: "Direct Exploit", 2: "Needs Investigation", 3: "Info Gathering"}
            current_prio = None
            for entry in playbook:
                if entry["priority"] != current_prio:
                    current_prio = entry["priority"]
                    playbook_html += f'<h3 style="color:#0066cc">Priority {current_prio} &mdash; {priority_labels.get(current_prio, "Other")}</h3>\n'
                playbook_html += (
                    f'<p style="margin:4px 0"><b>{escape(entry["title"])}</b><br/>'
                    f'<span style="color:#555;font-size:8pt">{escape(entry["description"])}</span></p>\n'
                    f'<pre>'
                )
                for cmd in entry["commands"]:
                    playbook_html += escape(cmd) + "<br/>"
                playbook_html += "</pre>\n"
        else:
            playbook_html = "<p>No exploit paths identified.</p>"

        # --- 7. Tool Outputs (all outputs, grouped, full content) ---
        tool_output_html = ""
        if tool_outputs:
            tool_output_html = '<div style="page-break-before:always"></div>\n'
            tool_output_html += '<h2>7. Tool Outputs</h2>\n'
            tool_output_html += f'<p style="color:#666;font-size:8pt">{len(tool_outputs)} scan output(s).</p>\n'
            grouped = self._group_tool_outputs(tool_outputs)
            for group_name, entries in grouped:
                tool_output_html += f'<h3 style="font-size:10pt;color:#0066cc">{escape(group_name)}</h3>\n'
                for rel_path, display_name, content in entries:
                    tool_output_html += (
                        f'<h4 style="font-size:8pt;color:#333;margin:8px 0 2px">{escape(display_name)}</h4>\n'
                        f'<pre style="font-size:7pt">{escape(content).replace(chr(10), "<br/>")}</pre>\n'
                    )

        return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8"/>
<title>CTF Recon Report &mdash; {escape(self.target)}</title>
<style>
@page {{
    size: A4;
    margin: 1.5cm 2cm;
}}
body {{
    font-family: Helvetica, Arial, sans-serif;
    font-size: 9pt;
    color: #222;
    line-height: 1.5;
}}
h1 {{
    color: #0066cc;
    font-size: 18pt;
    border-bottom: 2px solid #0066cc;
    padding-bottom: 6px;
}}
h2 {{
    color: #0066cc;
    font-size: 13pt;
    border-bottom: 1px solid #ccc;
    padding-bottom: 4px;
    margin-top: 18px;
}}
h3 {{
    font-size: 11pt;
    margin-top: 10px;
    margin-bottom: 4px;
}}
table {{
    width: 100%;
    border-collapse: collapse;
    margin: 8px 0;
}}
th, td {{
    padding: 5px 8px;
    text-align: left;
    border-bottom: 1px solid #ccc;
    font-size: 8pt;
}}
th {{
    background-color: #e8e8e8;
    color: #0066cc;
    font-weight: bold;
}}
.meta {{
    color: #666;
    font-size: 9pt;
}}
pre {{
    background-color: #f0f0f0;
    padding: 6px 8px;
    font-size: 7pt;
    font-family: Courier, monospace;
    white-space: pre-wrap;
    word-break: break-all;
}}
code {{
    background-color: #f0f0f0;
    padding: 1px 4px;
    font-family: Courier, monospace;
    font-size: 7pt;
}}
.footer {{
    text-align: center;
    color: #999;
    font-size: 7pt;
    border-top: 1px solid #ccc;
    padding-top: 8px;
    margin-top: 20px;
}}
</style>
</head>
<body>
<h1>CTF Recon Report</h1>
<p class="meta">
    Target: <b>{escape(self.target)}</b> | OS: {os_info} |
    Generated: {generated}
</p>

{target_profile}

{attack_surface}

{web_analysis}

<h2>4. Vulnerability Assessment</h2>
{findings_html if findings_html else '<p>No findings recorded.</p>'}

<h2>5. Credentials</h2>
{f'''<table>
<tr><th>Username</th><th>Password</th><th>Hash</th><th>Domain</th><th>Source</th><th>Status</th></tr>
{cred_rows}
</table>''' if cred_rows else '<p>No credentials discovered.</p>'}

<h2>6. Exploitation Playbook</h2>
{playbook_html}

{tool_output_html}

<div class="footer">
    Generated by CTF Recon Toolkit | {generated}
</div>
</body>
</html>"""

    # ------------------------------------------------------------------
    # HTML builder
    # ------------------------------------------------------------------

    def _build_html(self, tool_outputs: dict[str, str]) -> str:
        """Build the complete HTML document."""
        generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        sections = [
            self._section_target_profile(),
            self._section_attack_surface(),
            self._section_web_analysis(),
            self._section_findings(),
            self._section_credentials(),
            self._section_exploit_playbook(),
            self._section_tool_outputs(tool_outputs),
        ]

        body = "\n".join(sections)

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CTF Recon Report — {escape(self.target)}</title>
{self._css()}
</head>
<body>
<header>
    <h1>CTF Recon Report</h1>
    <p class="meta">Target: <strong>{escape(self.target)}</strong> | Generated: {generated}</p>
</header>
<nav id="toc">
    <h2>Table of Contents</h2>
    <ol>
        <li><a href="#target-profile">Target Profile</a></li>
        <li><a href="#attack-surface">Attack Surface</a></li>
        <li><a href="#web-analysis">Web Application Analysis</a></li>
        <li><a href="#findings">Vulnerability Assessment</a></li>
        <li><a href="#credentials">Credentials</a></li>
        <li><a href="#exploit-playbook">Exploitation Playbook</a></li>
        <li><a href="#tool-outputs">Tool Outputs</a></li>
    </ol>
</nav>
{body}
<footer>
    <p>Generated by CTF Recon Toolkit | {generated}</p>
</footer>
{self._js()}
</body>
</html>"""

    # ------------------------------------------------------------------
    # CSS / JS
    # ------------------------------------------------------------------

    def _css(self) -> str:
        return """<style>
:root {
    --bg: #1a1a2e;
    --bg-card: #16213e;
    --bg-code: #0f3460;
    --text: #e0e0e0;
    --text-muted: #a0a0a0;
    --accent: #00d2ff;
    --border: #2a2a4a;
    --critical: #ff4444;
    --high: #ff8c00;
    --medium: #ffd700;
    --low: #4da6ff;
    --info: #888;
}
*, *::before, *::after { box-sizing: border-box; }
body {
    font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
    background: var(--bg);
    color: var(--text);
    margin: 0;
    padding: 20px 40px;
    line-height: 1.6;
}
header { text-align: center; padding: 20px 0 10px; border-bottom: 2px solid var(--accent); margin-bottom: 30px; }
header h1 { margin: 0; color: var(--accent); font-size: 2em; }
header .meta { color: var(--text-muted); margin-top: 8px; }
nav#toc { background: var(--bg-card); padding: 15px 25px; border-radius: 8px; margin-bottom: 30px; }
nav#toc h2 { margin-top: 0; font-size: 1.1em; color: var(--accent); }
nav#toc ol { padding-left: 20px; }
nav#toc a { color: var(--accent); text-decoration: none; }
nav#toc a:hover { text-decoration: underline; }
section { margin-bottom: 40px; }
h2 { color: var(--accent); border-bottom: 1px solid var(--border); padding-bottom: 8px; }
h3 { color: var(--text); margin-top: 20px; }
table { width: 100%; border-collapse: collapse; margin: 15px 0; }
th, td { padding: 10px 14px; text-align: left; border-bottom: 1px solid var(--border); }
th { background: var(--bg-code); color: var(--accent); font-weight: 600; }
tr:hover { background: rgba(0,210,255,0.05); }
.card { background: var(--bg-card); border-radius: 8px; padding: 15px 20px; margin: 12px 0; border-left: 4px solid var(--info); }
.card.critical { border-left-color: var(--critical); }
.card.high { border-left-color: var(--high); }
.card.medium { border-left-color: var(--medium); }
.card.low { border-left-color: var(--low); }
.card.info { border-left-color: var(--info); }
.severity-badge { display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 0.8em; font-weight: 700; text-transform: uppercase; color: #fff; }
.severity-badge.critical { background: var(--critical); }
.severity-badge.high { background: var(--high); color: #000; }
.severity-badge.medium { background: var(--medium); color: #000; }
.severity-badge.low { background: var(--low); }
.severity-badge.info { background: var(--info); }
.stat-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 15px; margin: 20px 0; }
.stat-box { background: var(--bg-card); border-radius: 8px; padding: 15px; text-align: center; }
.stat-box .value { font-size: 2em; font-weight: 700; color: var(--accent); }
.stat-box .label { color: var(--text-muted); font-size: 0.9em; }
details { background: var(--bg-card); border-radius: 8px; margin: 10px 0; }
details summary { cursor: pointer; padding: 12px 16px; font-weight: 600; color: var(--accent); }
details summary:hover { background: rgba(0,210,255,0.08); border-radius: 8px; }
details pre { margin: 0; padding: 12px 16px; overflow-x: auto; }
pre, code { font-family: 'Cascadia Code', 'Fira Code', 'Consolas', monospace; font-size: 0.9em; }
pre { background: var(--bg-code); color: #ddd; padding: 14px; border-radius: 6px; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }
.pwd-cell { font-family: monospace; }
.pwd-mask { cursor: pointer; color: var(--accent); user-select: none; }
footer { text-align: center; color: var(--text-muted); font-size: 0.85em; padding: 30px 0 10px; border-top: 1px solid var(--border); margin-top: 40px; }
/* Print styles */
@media print {
    :root { --bg: #fff; --bg-card: #f5f5f5; --bg-code: #eee; --text: #222; --text-muted: #666; --accent: #0066cc; --border: #ccc; }
    body { padding: 0; font-size: 11pt; }
    header { border-bottom-color: #0066cc; }
    .card { break-inside: avoid; }
    details { break-inside: avoid; }
    details[open] summary ~ * { display: block; }
    nav#toc { break-after: page; }
}
</style>"""

    def _js(self) -> str:
        return """<script>
document.querySelectorAll('.pwd-mask').forEach(function(el) {
    el.addEventListener('click', function() {
        var real = this.getAttribute('data-real');
        if (this.textContent === '********') {
            this.textContent = real;
        } else {
            this.textContent = '********';
        }
    });
});
</script>"""

    # ------------------------------------------------------------------
    # Report sections
    # ------------------------------------------------------------------

    def _section_target_profile(self) -> str:
        """Target Profile section."""
        os_detail = ""
        os_findings = [f for f in self.session.findings if f.category == "nmap" and "os detection" in f.title.lower()]
        if os_findings:
            os_detail = "<br>".join(escape(f.description) for f in os_findings)

        return f"""<section id="target-profile">
<h2>1. Target Profile</h2>
<table>
<thead><tr><th>Property</th><th>Value</th></tr></thead>
<tbody>
    <tr><td>IP Address</td><td>{escape(self.target)}</td></tr>
    <tr><td>OS Type</td><td>{escape(self.session.os_type)}</td></tr>
    <tr><td>Hostname</td><td>{escape(self.session.hostname) or '<em>unknown</em>'}</td></tr>
    <tr><td>Domain</td><td>{escape(self.session.domain) or '<em>unknown</em>'}</td></tr>
    <tr><td>Active Directory</td><td>{'Yes' if self.session.is_ad else 'No'}</td></tr>
    <tr><td>Scan Mode</td><td>{'Full Scan' if getattr(self.config, 'full_scan', False) else 'Standard'}</td></tr>
    {f'<tr><td>OS Detail</td><td>{os_detail}</td></tr>' if os_detail else ''}
</tbody>
</table>
</section>"""

    def _section_attack_surface(self) -> str:
        """Per-service attack surface breakdown."""
        if not self.session.ports:
            return """<section id="attack-surface">
<h2>2. Attack Surface</h2>
<p>No ports discovered.</p>
</section>"""

        grouped = self._group_findings_by_port()
        content = ""
        for p in sorted(self.session.ports, key=lambda x: x.port):
            product_version = f"{p.product} {p.version}".strip() or "unknown"
            content += f'<h3>Port {p.port}/{escape(p.protocol)} — {escape(p.service)} ({escape(product_version)})</h3>\n'
            port_findings = grouped.get(p.port, [])
            if port_findings:
                for f in port_findings:
                    data_html = ""
                    if f.data:
                        data_items = ", ".join(
                            f"{escape(str(k))}: {escape(str(v)[:80])}" for k, v in f.data.items()
                        )
                        data_html = f'<p style="color:var(--text-muted);font-size:0.85em;margin:2px 0 0">Data: {data_items}</p>'
                    content += f"""<div class="card {f.severity}">
    <span class="severity-badge {f.severity}">{f.severity}</span>
    <strong> {escape(f.title)}</strong>
    <p style="margin:4px 0">{escape(f.description)}</p>
    {data_html}
</div>\n"""
            else:
                content += '<p style="color:var(--text-muted)">No specific findings for this service.</p>\n'

        return f"""<section id="attack-surface">
<h2>2. Attack Surface</h2>
{content}
</section>"""

    def _section_web_analysis(self) -> str:
        """Web Application Analysis section."""
        web_findings = [f for f in self.session.findings if f.category == "web"]
        if not web_findings:
            return """<section id="web-analysis">
<h2>3. Web Application Analysis</h2>
<p>No web findings.</p>
</section>"""

        content = ""

        # Technologies
        all_techs: list[str] = []
        for f in web_findings:
            all_techs.extend(f.data.get("technologies", []))
        if all_techs:
            content += f'<p><strong>Technologies:</strong> {escape(", ".join(set(all_techs)))}</p>\n'

        # Hostnames
        if self.session.hostname:
            content += f'<p><strong>Hostname:</strong> {escape(self.session.hostname)}'
            if self.session.domain:
                content += f' | <strong>Domain:</strong> {escape(self.session.domain)}'
            content += '</p>\n'

        # Forms / SSRF
        form_findings = [f for f in web_findings if "form" in f.title.lower() or "ssrf" in f.title.lower()]
        if form_findings:
            content += '<h3>Forms / Input Vectors</h3>\n'
            for f in form_findings:
                content += f"""<div class="card {f.severity}">
    <span class="severity-badge {f.severity}">{f.severity}</span>
    <strong> {escape(f.title)}</strong>
    <p>{escape(f.description)}</p>
</div>\n"""

        # Discovered paths
        path_findings = [f for f in web_findings if f.data.get("paths")]
        if path_findings:
            content += '<h3>Discovered Paths</h3>\n<ul>\n'
            for f in path_findings:
                for path in f.data["paths"][:15]:
                    content += f'<li><code>{escape(str(path))}</code></li>\n'
            content += '</ul>\n'

        # Other web findings
        shown_ids = set(id(f) for f in form_findings + path_findings + [f for f in web_findings if f.data.get("technologies")])
        other_web = [f for f in web_findings if id(f) not in shown_ids]
        for f in other_web:
            content += f"""<div class="card {f.severity}">
    <span class="severity-badge {f.severity}">{f.severity}</span>
    <strong> {escape(f.title)}</strong>
    <p>{escape(f.description)}</p>
</div>\n"""

        return f"""<section id="web-analysis">
<h2>3. Web Application Analysis</h2>
{content}
</section>"""

    def _section_findings(self) -> str:
        """Findings grouped by severity."""
        if not self.session.findings:
            return """<section id="findings">
<h2>4. Vulnerability Assessment</h2>
<p>No findings recorded.</p>
</section>"""

        severity_order = ["critical", "high", "medium", "low", "info"]
        grouped: dict[str, list] = {s: [] for s in severity_order}
        for f in self.session.findings:
            bucket = f.severity if f.severity in grouped else "info"
            grouped[bucket].append(f)

        cards = ""
        for sev in severity_order:
            for f in grouped[sev]:
                data_html = ""
                if f.data:
                    data_items = ", ".join(
                        f"{escape(str(k))}: {escape(str(v))}" for k, v in f.data.items()
                    )
                    data_html = f'<p style="color:var(--text-muted);font-size:0.9em;margin:5px 0 0">Data: {data_items}</p>'
                cards += f"""<div class="card {sev}">
    <span class="severity-badge {sev}">{sev}</span>
    <strong> {escape(f.title)}</strong>
    <span style="color:var(--text-muted)"> [{escape(f.category)}]</span>
    <p>{escape(f.description)}</p>
    {data_html}
</div>\n"""

        return f"""<section id="findings">
<h2>4. Vulnerability Assessment</h2>
{cards}
</section>"""

    def _section_credentials(self) -> str:
        """Credentials table with masked passwords."""
        if not self.session.credentials:
            return """<section id="credentials">
<h2>5. Credentials</h2>
<p>No credentials discovered.</p>
</section>"""

        rows = ""
        for c in self.session.credentials:
            status = '<span style="color:var(--accent)">valid</span>' if c.valid else "unverified"
            domain_display = escape(c.domain) if c.domain else "-"
            hash_display = escape(c.hash[:20] + "...") if c.hash and len(c.hash) > 20 else escape(c.hash) if c.hash else "-"
            rows += f"""<tr>
    <td>{escape(c.username)}</td>
    <td class="pwd-cell"><span class="pwd-mask" data-real="{escape(c.password)}">********</span></td>
    <td>{hash_display}</td>
    <td>{domain_display}</td>
    <td>{escape(c.source)}</td>
    <td>{status}</td>
</tr>\n"""

        return f"""<section id="credentials">
<h2>5. Credentials</h2>
<table>
<thead><tr><th>Username</th><th>Password</th><th>Hash</th><th>Domain</th><th>Source</th><th>Status</th></tr></thead>
<tbody>
{rows}</tbody>
</table>
<p style="color:var(--text-muted);font-size:0.85em">Click "********" to reveal passwords.</p>
</section>"""

    def _section_exploit_playbook(self) -> str:
        """Exploitation Playbook section with prioritized commands."""
        playbook = self._build_exploit_playbook()
        if not playbook:
            return """<section id="exploit-playbook">
<h2>6. Exploitation Playbook</h2>
<p>No exploit paths identified.</p>
</section>"""

        priority_labels = {1: "Direct Exploit", 2: "Needs Investigation", 3: "Info Gathering"}
        content = ""
        current_prio = None
        for entry in playbook:
            if entry["priority"] != current_prio:
                current_prio = entry["priority"]
                content += f'<h3>Priority {current_prio} — {priority_labels.get(current_prio, "Other")}</h3>\n'
            content += f"""<div class="card info" style="border-left-color:var(--accent)">
    <strong>{escape(entry['title'])}</strong>
    <p style="color:var(--text-muted);margin:4px 0">{escape(entry['description'])}</p>
    <pre>{''.join(escape(cmd) + chr(10) for cmd in entry['commands'])}</pre>
</div>\n"""

        return f"""<section id="exploit-playbook">
<h2>6. Exploitation Playbook</h2>
{content}
</section>"""

    def _section_tool_outputs(self, tool_outputs: dict[str, str]) -> str:
        """Collapsible tool output blocks grouped by service."""
        if not tool_outputs:
            return """<section id="tool-outputs">
<h2>7. Tool Outputs</h2>
<p>No tool output files found.</p>
</section>"""

        blocks = ""
        grouped = self._group_tool_outputs(tool_outputs)
        for group_name, entries in grouped:
            blocks += f'<h3>{escape(group_name)}</h3>\n'
            for rel_path, display_name, content in entries:
                blocks += f"""<details>
<summary>{escape(display_name)}</summary>
<pre>{escape(content)}</pre>
</details>\n"""

        return f"""<section id="tool-outputs">
<h2>7. Tool Outputs</h2>
<p>{len(tool_outputs)} scan output(s).</p>
{blocks}
</section>"""

