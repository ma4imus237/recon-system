"""
Windows Reconnaissance Module

Service enumeration for Windows machines.
Covers SMB, RPC, WinRM, MSSQL, and RDP.
"""

import re
from pathlib import Path

from .config import Config, NMAP_SCRIPTS, TOOLS, TIMEOUTS
from .utils import (
    Console,
    ReconSession,
    Finding,
    Credential,
    run_command,
    run_nmap_scripts,
    safe_write_file,
    print_module_summary,
)


class WindowsRecon:
    """
    Windows-specific reconnaissance.

    Performs service enumeration for common Windows services.
    """

    def __init__(self, config: Config, session: ReconSession):
        self.config = config
        self.session = session
        self.target = config.target
        self.output_dir = session.output_dir / "windows"
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def run(self) -> ReconSession:
        """Run Windows-specific reconnaissance."""
        Console.header(f"Windows Reconnaissance: {self.target}")

        open_ports = self.session.get_open_ports()

        # SMB Enumeration (Priority - most info)
        if 445 in open_ports or 139 in open_ports:
            self._enum_smb()

        # RPC Enumeration
        if 135 in open_ports:
            self._enum_rpc()

        # WinRM Check
        if 5985 in open_ports or 5986 in open_ports:
            self._enum_winrm()

        # MSSQL Enumeration
        if 1433 in open_ports:
            self._enum_mssql()

        # RDP Enumeration
        if 3389 in open_ports:
            self._enum_rdp()

        # Print summary
        self._print_summary()

        # Save session
        self.session.save()

        return self.session

    def _enum_smb(self):
        """Enumerate SMB service."""
        Console.subheader("SMB Enumeration (Port 445)")

        # OS Discovery via SMB
        Console.info("Getting OS info via SMB...")
        output_file = self.output_dir / "smb_os.txt"
        returncode, stdout, stderr = run_nmap_scripts(
            self.target, "smb-os-discovery", 445, output_file, timeout=TIMEOUTS["standard"]
        )

        if returncode == 0 and stdout:
            # Extract OS info
            os_match = re.search(r"OS: (.+)", stdout)
            if os_match:
                os_info = os_match.group(1)
                Console.finding("SMB", f"OS: {os_info}")
                self.session.hostname = os_info

            # Extract computer name
            name_match = re.search(r"Computer name: (.+)", stdout)
            if name_match:
                self.session.hostname = name_match.group(1)
                Console.finding("SMB", f"Hostname: {self.session.hostname}")

            # Extract domain
            domain_match = re.search(r"Domain name: (.+)", stdout)
            if domain_match:
                self.session.domain = domain_match.group(1)
                Console.finding("SMB", f"Domain: {self.session.domain}")

        # Null Session Check
        Console.info("Checking for null session access...")
        self._check_null_session()

        # Share Enumeration
        Console.info("Enumerating SMB shares...")
        self._enum_smb_shares()

        # User Enumeration via RID cycling
        if self.config.interactive:
            if Console.confirm("Attempt user enumeration via RID cycling?", default=True):
                self._enum_smb_users()

        # Nmap SMB vulnerability scripts
        Console.info("Checking for SMB vulnerabilities...")
        self._check_smb_vulns()

    def _check_null_session(self):
        """Check for null session access."""
        # Try smbclient with null session
        command = ["smbclient", "-N", "-L", f"//{self.target}"]
        returncode, stdout, stderr = run_command(command, timeout=30)

        if returncode == 0:
            self.session.add_finding(Finding(
                category="smb",
                title="SMB Null Session Allowed",
                description="Null session access is permitted",
                severity="medium",
            ))
            Console.success("Null session access ALLOWED!")

            self.session.add_credential(Credential(
                username="",
                password="",
                source="smb-null-session",
                valid=True
            ))
        else:
            Console.info("Null session access denied")

        # Also try smbmap
        command = ["smbmap", "-H", self.target, "-u", "", "-p", ""]
        returncode, stdout, stderr = run_command(command, timeout=30)

        if returncode == 0 and stdout:
            # Save output
            smbmap_file = self.output_dir / "smbmap_null.txt"
            safe_write_file(smbmap_file, stdout)

    def _enum_smb_shares(self):
        """Enumerate SMB shares."""
        # Using smbmap
        command = ["smbmap", "-H", self.target]
        returncode, stdout, stderr = run_command(command, timeout=60)

        if returncode == 0 and stdout:
            Console.finding("SMB", "Shares discovered:")
            print(stdout)

            # Save output
            shares_file = self.output_dir / "smb_shares.txt"
            safe_write_file(shares_file, stdout)

            # Parse shares for interesting ones
            if "READ" in stdout:
                self.session.add_finding(Finding(
                    category="smb",
                    title="Readable SMB Shares",
                    description="Some shares are readable - check for sensitive files",
                    severity="low",
                ))

        # With credentials if available
        if self.session.credentials:
            for cred in self.session.credentials:
                if cred.valid and cred.username:
                    Console.info(f"Trying shares with {cred.username}...")
                    if cred.password:
                        command = ["smbmap", "-H", self.target, "-u", cred.username, "-p", cred.password]
                    elif cred.hash:
                        command = ["smbmap", "-H", self.target, "-u", cred.username, "-p", cred.hash]
                    else:
                        continue

                    returncode, stdout, stderr = run_command(command, timeout=60)
                    if returncode == 0 and stdout:
                        Console.finding("SMB", f"Shares with {cred.username}:")
                        print(stdout)

                        auth_shares_file = self.output_dir / f"smb_shares_{cred.username}.txt"
                        safe_write_file(auth_shares_file, stdout)

    def _enum_smb_users(self):
        """Enumerate users via RID cycling."""
        Console.info("Enumerating users via RID cycling...")

        # Using crackmapexec
        command = [
            "crackmapexec", "smb", self.target,
            "-u", "", "-p", "", "--rid-brute"
        ]
        returncode, stdout, stderr = run_command(command, timeout=120)

        if returncode == 0 and stdout:
            # Save output
            users_file = self.output_dir / "smb_users_rid.txt"
            safe_write_file(users_file, stdout)

            # Parse users
            users = re.findall(r"\(SidTypeUser\)\s+\\(.+)", stdout)
            if users:
                Console.finding("SMB", f"Users found ({len(users)}):")
                for user in users[:20]:
                    print(f"    {user}")
                if len(users) > 20:
                    print(f"    ... and {len(users) - 20} more")

                self.session.add_finding(Finding(
                    category="smb",
                    title=f"SMB Users Enumerated ({len(users)})",
                    description="Users discovered via RID cycling",
                    severity="info",
                    data={"users": users}
                ))
        else:
            Console.info("RID cycling failed or returned no results")

        # Also try enum4linux-ng
        Console.info("Running enum4linux-ng...")
        enum_file = self.output_dir / "enum4linux.txt"
        command = ["enum4linux-ng", "-A", self.target, "-oA", str(self.output_dir / "enum4linux")]
        returncode, stdout, stderr = run_command(command, timeout=300)

        if returncode == 0:
            Console.success(f"enum4linux output saved to {self.output_dir}/enum4linux.*")

    def _check_smb_vulns(self):
        """Check for SMB vulnerabilities."""
        output_file = self.output_dir / "smb_vulns.txt"

        # EternalBlue (MS17-010)
        Console.info("Checking for MS17-010 (EternalBlue)...")
        returncode, stdout, stderr = run_nmap_scripts(
            self.target, "smb-vuln-ms17-010", 445, output_file, timeout=TIMEOUTS["standard"]
        )

        if returncode == 0 and "VULNERABLE" in stdout:
            self.session.add_finding(Finding(
                category="smb",
                title="MS17-010 (EternalBlue) Vulnerable",
                description="System is vulnerable to EternalBlue - CRITICAL",
                severity="critical",
                data={"cve": "MS17-010"}
            ))
            Console.success("VULNERABLE to MS17-010 (EternalBlue)!")

        # SMB Signing
        Console.info("Checking SMB signing...")
        command = [
            "nmap", "--script", "smb-security-mode",
            "-p", "445", self.target
        ]
        returncode, stdout, stderr = run_command(command, timeout=30)

        if "signing disabled" in stdout.lower() or "message_signing: disabled" in stdout.lower():
            self.session.add_finding(Finding(
                category="smb",
                title="SMB Signing Disabled",
                description="SMB signing is disabled - relay attacks possible",
                severity="medium",
            ))
            Console.warning("SMB signing is DISABLED")

    def _enum_rpc(self):
        """Enumerate RPC service."""
        Console.subheader("RPC Enumeration (Port 135)")

        # Try rpcclient with null session
        Console.info("Attempting RPC null session...")

        # Using rpcclient
        rpc_commands = [
            ("enumdomusers", "Domain users"),
            ("enumdomgroups", "Domain groups"),
            ("querydispinfo", "User info"),
        ]

        for rpc_cmd, description in rpc_commands:
            command = [
                "rpcclient", "-U", "", "-N", self.target,
                "-c", rpc_cmd
            ]
            returncode, stdout, stderr = run_command(command, timeout=30)

            if returncode == 0 and stdout and "NT_STATUS" not in stdout:
                Console.finding("RPC", f"{description}:")
                # Limit output
                lines = stdout.strip().split("\n")
                for line in lines[:10]:
                    print(f"    {line}")
                if len(lines) > 10:
                    print(f"    ... and {len(lines) - 10} more")

                # Save output
                rpc_file = self.output_dir / f"rpc_{rpc_cmd}.txt"
                safe_write_file(rpc_file, stdout)

                self.session.add_finding(Finding(
                    category="rpc",
                    title="RPC Null Session Access",
                    description=f"RPC {description} enumeration succeeded",
                    severity="medium",
                ))
                break
        else:
            Console.info("RPC null session access denied")

    def _enum_winrm(self):
        """Check WinRM access."""
        Console.subheader("WinRM Check (Port 5985/5986)")

        port = 5985 if 5985 in self.session.get_open_ports() else 5986

        Console.info(f"WinRM detected on port {port}")
        self.session.add_finding(Finding(
            category="winrm",
            title="WinRM Available",
            description=f"WinRM is available on port {port} - can be used with valid credentials",
            severity="info",
        ))

        # Test with credentials if available
        if self.session.credentials:
            for cred in self.session.credentials:
                if cred.valid and cred.username and cred.password:
                    Console.info(f"Testing WinRM with {cred.username}...")
                    command = [
                        "crackmapexec", "winrm", self.target,
                        "-u", cred.username, "-p", cred.password
                    ]
                    returncode, stdout, stderr = run_command(command, timeout=30)

                    if "Pwn3d!" in stdout or "(Pwn3d!)" in stdout:
                        self.session.add_finding(Finding(
                            category="winrm",
                            title="WinRM Access Confirmed",
                            description=f"WinRM access with {cred.username} - can get shell",
                            severity="high",
                        ))
                        Console.success(f"WinRM access confirmed with {cred.username}!")
                        Console.info(f"Use: evil-winrm -i {self.target} -u {cred.username} -p '{cred.password}'")

    def _enum_mssql(self):
        """Enumerate MSSQL service."""
        Console.subheader("MSSQL Enumeration (Port 1433)")

        # Nmap MSSQL scripts
        Console.info("Running MSSQL enumeration scripts...")
        output_file = self.output_dir / "mssql_enum.txt"
        returncode, stdout, stderr = run_nmap_scripts(
            self.target, NMAP_SCRIPTS["mssql"], 1433, output_file, timeout=TIMEOUTS["extended"]
        )

        if returncode == 0:
            Console.success(f"MSSQL enumeration saved to {output_file}")

            # Check for empty password
            if "Empty password" in stdout or "ms-sql-empty-password" in stdout:
                self.session.add_finding(Finding(
                    category="mssql",
                    title="MSSQL Empty SA Password",
                    description="MSSQL SA account may have empty password",
                    severity="critical",
                ))
                self.session.add_credential(Credential(
                    username="sa",
                    password="",
                    source="mssql-empty-password",
                ))

            # Check for version info
            version_match = re.search(r"Version: (.+)", stdout)
            if version_match:
                Console.finding("MSSQL", f"Version: {version_match.group(1)}")

        # Interactive: Try default credentials
        if self.config.interactive:
            if Console.confirm("Test MSSQL default credentials?", default=False):
                self._test_mssql_creds()

    def _test_mssql_creds(self):
        """Test common MSSQL credentials."""
        default_creds = [
            ("sa", ""),
            ("sa", "sa"),
            ("sa", "password"),
            ("sa", "Password1"),
        ]

        for user, pwd in default_creds:
            Console.info(f"Testing {user}:{pwd or '(empty)'}...")
            command = [
                "crackmapexec", "mssql", self.target,
                "-u", user, "-p", pwd
            ]
            returncode, stdout, stderr = run_command(command, timeout=15)

            if returncode == 0 and "+" in stdout:
                self.session.add_credential(Credential(
                    username=user,
                    password=pwd,
                    source="mssql-default",
                    valid=True,
                ))
                Console.success(f"Valid MSSQL credentials: {user}:{pwd}")
                break

    def _enum_rdp(self):
        """Enumerate RDP service."""
        Console.subheader("RDP Enumeration (Port 3389)")

        # Nmap RDP scripts
        Console.info("Running RDP enumeration scripts...")
        output_file = self.output_dir / "rdp_enum.txt"
        returncode, stdout, stderr = run_nmap_scripts(
            self.target, NMAP_SCRIPTS["rdp"], 3389, output_file, timeout=TIMEOUTS["standard"]
        )

        if returncode == 0:
            Console.success(f"RDP enumeration saved to {output_file}")

            # Extract info
            if "rdp-ntlm-info" in stdout:
                # Parse product version
                product_match = re.search(r"Product_Version: (.+)", stdout)
                if product_match:
                    Console.finding("RDP", f"Version: {product_match.group(1)}")

                # Parse hostname
                hostname_match = re.search(r"DNS_Computer_Name: (.+)", stdout)
                if hostname_match:
                    self.session.hostname = hostname_match.group(1).strip()
                    Console.finding("RDP", f"Hostname: {self.session.hostname}")

                # Parse domain
                domain_match = re.search(r"DNS_Domain_Name: (.+)", stdout)
                if domain_match:
                    self.session.domain = domain_match.group(1).strip()
                    Console.finding("RDP", f"Domain: {self.session.domain}")

        # Check for BlueKeep (CVE-2019-0708)
        Console.info("Checking for BlueKeep (CVE-2019-0708)...")
        command = [
            "nmap", "--script", "rdp-vuln-ms12-020",
            "-p", "3389", self.target
        ]
        returncode, stdout, stderr = run_command(command, timeout=60)

        # Note: BlueKeep requires specific script, this is a placeholder
        Console.info("Manual check recommended: Use rdp_scanner for BlueKeep")

    def _print_summary(self):
        """Print enumeration summary."""
        print_module_summary("Windows Recon Summary", self.session)

        # Windows-specific attack vector hints
        Console.subheader("Potential Attack Vectors")
        if any(f.severity == "critical" for f in self.session.findings):
            Console.warning("Critical vulnerabilities found - exploit immediately")
        if self.session.is_ad:
            Console.info("AD environment - run AD recon module")
        if any(f.category == "winrm" for f in self.session.findings):
            Console.info("WinRM available - can get shell with valid creds")


def run_windows_recon(session: ReconSession, interactive: bool = True) -> ReconSession:
    """
    Convenience function to run Windows recon.

    Args:
        session: Existing ReconSession with port scan results
        interactive: Whether to prompt for user input

    Returns:
        Updated ReconSession
    """
    config = Config(
        target=session.target,
        output_dir=session.output_dir.parent,
        interactive=interactive,
    )

    recon = WindowsRecon(config, session)
    return recon.run()
