"""
Linux Reconnaissance Module

Service enumeration for Linux machines.
Covers SSH, FTP, NFS, SMTP, DNS, and database services.
"""

import re
import socket
from pathlib import Path

from .config import Config, NMAP_SCRIPTS, WORDLISTS, TIMEOUTS, _sanitize_dirname
from .utils import (
    Console,
    ReconSession,
    Finding,
    Credential,
    run_command,
    run_nmap_scripts,
    safe_write_file,
    print_module_summary,
    validate_domain,
)


class LinuxRecon:
    """
    Linux-specific reconnaissance.

    Performs service enumeration for common Linux services.
    """

    def __init__(self, config: Config, session: ReconSession):
        self.config = config
        self.session = session
        self.target = config.target
        self.output_dir = session.output_dir / "linux"
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def run(self) -> ReconSession:
        """Run Linux-specific reconnaissance."""
        Console.header(f"Linux Reconnaissance: {self.target}")

        open_ports = self.session.get_open_ports()

        # SSH Enumeration
        if 22 in open_ports:
            self._enum_ssh()

        # FTP Enumeration
        if 21 in open_ports:
            self._enum_ftp()

        # NFS Enumeration
        if 2049 in open_ports:
            self._enum_nfs()

        # SMTP Enumeration
        smtp_ports = [25, 465, 587]
        if any(p in open_ports for p in smtp_ports):
            self._enum_smtp()

        # DNS Enumeration
        if 53 in open_ports:
            self._enum_dns()

        # Database Enumeration
        if 3306 in open_ports:
            self._enum_mysql()
        if 5432 in open_ports:
            self._enum_postgresql()
        if 6379 in open_ports:
            self._enum_redis()
        if 27017 in open_ports:
            self._enum_mongodb()

        # Print summary
        self._print_summary()

        # Save session
        self.session.save()

        return self.session

    def _enum_ssh(self):
        """Enumerate SSH service."""
        Console.subheader("SSH Enumeration (Port 22)")

        # Banner grab
        Console.info("Grabbing SSH banner...")
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((self.target, 22))
            banner = sock.recv(1024).decode().strip()

            Console.finding("SSH", f"Banner: {banner}")

            # Parse version with separate major/minor capture groups
            if "OpenSSH" in banner:
                version_match = re.search(r"OpenSSH[_\s](\d+)\.(\d+)", banner)
                if version_match:
                    major = int(version_match.group(1))
                    minor = int(version_match.group(2))
                    version = f"{major}.{minor}"
                    Console.finding("SSH", f"OpenSSH Version: {version}")

                    # Check for known vulnerable versions
                    self._check_ssh_vulns(major, minor, banner)

        except Exception as e:
            Console.error(f"Failed to grab SSH banner: {e}")
        finally:
            if sock:
                sock.close()

        # SSH algorithm enumeration via nmap
        Console.info("Checking SSH algorithms...")
        output_file = self.output_dir / "ssh_enum.txt"
        returncode, stdout, stderr = run_nmap_scripts(
            self.target, NMAP_SCRIPTS["ssh"], 22, output_file, timeout=TIMEOUTS["standard"]
        )
        if returncode == 0:
            Console.success(f"SSH enumeration saved to {output_file}")

        # Interactive: User enumeration
        if self.config.interactive:
            if Console.confirm("Attempt SSH user enumeration (requires wordlist)?", default=False):
                self._ssh_user_enum()

    def _check_ssh_vulns(self, major: int, minor: int, banner: str):
        """Check for known SSH vulnerabilities."""
        version = f"{major}.{minor}"

        # CVE-2018-15473 - User enumeration (OpenSSH < 7.7)
        if major < 7 or (major == 7 and minor < 7):
            self.session.add_finding(Finding(
                category="ssh",
                title="SSH User Enumeration (CVE-2018-15473)",
                description=f"OpenSSH {version} may be vulnerable to user enumeration",
                severity="low",
                data={"cve": "CVE-2018-15473", "version": version}
            ))

        # Very old versions
        if major < 7:
            self.session.add_finding(Finding(
                category="ssh",
                title="Outdated OpenSSH Version",
                description=f"OpenSSH {version} is outdated - check for known exploits",
                severity="medium",
                data={"version": version}
            ))

    def _ssh_user_enum(self):
        """Attempt SSH user enumeration."""
        Console.info("Starting SSH user enumeration...")
        # This would use ssh-username-enum.py or similar
        # For now, just note it as a manual step
        self.session.add_note("SSH user enumeration requested - run manually with ssh-username-enum.py")
        Console.warning("Manual step: Run ssh-username-enum.py for user enumeration")

    def _enum_ftp(self):
        """Enumerate FTP service."""
        Console.subheader("FTP Enumeration (Port 21)")

        # Banner grab and anonymous check
        Console.info("Checking FTP anonymous access...")

        # Use nmap FTP scripts
        output_file = self.output_dir / "ftp_enum.txt"
        returncode, stdout, stderr = run_nmap_scripts(
            self.target, NMAP_SCRIPTS["ftp"], 21, output_file, timeout=TIMEOUTS["extended"]
        )

        if returncode == 0 and stdout:
            # Check for anonymous access
            if "Anonymous FTP login allowed" in stdout or "ftp-anon:" in stdout:
                self.session.add_finding(Finding(
                    category="ftp",
                    title="FTP Anonymous Access Allowed",
                    description="Anonymous FTP login is enabled - check for sensitive files",
                    severity="medium",
                ))
                Console.success("Anonymous FTP access ALLOWED!")

                # Add credential
                self.session.add_credential(Credential(
                    username="anonymous",
                    password="anonymous@",
                    source="ftp-anon",
                    valid=True
                ))

                # Offer to list files
                if self.config.interactive:
                    if Console.confirm("List FTP directory contents?"):
                        self._ftp_list_files()
            else:
                Console.info("Anonymous FTP access denied")

            # Check for vulnerabilities
            if "vsftpd 2.3.4" in stdout:
                self.session.add_finding(Finding(
                    category="ftp",
                    title="vsftpd 2.3.4 Backdoor (CVE-2011-2523)",
                    description="vsftpd 2.3.4 contains a backdoor - CRITICAL",
                    severity="critical",
                    data={"cve": "CVE-2011-2523"}
                ))

            if "ProFTPD 1.3.3c" in stdout:
                self.session.add_finding(Finding(
                    category="ftp",
                    title="ProFTPD 1.3.3c Backdoor",
                    description="ProFTPD 1.3.3c may contain a backdoor",
                    severity="high",
                ))

        Console.success(f"FTP enumeration saved to {output_file}")

    def _ftp_list_files(self):
        """List files via anonymous FTP."""
        Console.info("Listing FTP files...")
        command = [
            "ftp", "-n", self.target
        ]
        # FTP commands via stdin would be complex - use curl instead
        command = [
            "curl", "-s", "--list-only", f"ftp://{self.target}/"
        ]
        returncode, stdout, stderr = run_command(command, timeout=30)

        if returncode == 0 and stdout:
            files = stdout.strip().split("\n")
            Console.finding("FTP", f"Files found ({len(files)}):")
            for f in files[:20]:  # Limit display
                print(f"    {f}")
            if len(files) > 20:
                print(f"    ... and {len(files) - 20} more")

            # Save file list
            file_list = self.output_dir / "ftp_files.txt"
            safe_write_file(file_list, stdout)
            Console.success(f"File list saved to {file_list}")

    def _enum_nfs(self):
        """Enumerate NFS shares."""
        Console.subheader("NFS Enumeration (Port 2049)")

        # showmount
        Console.info("Checking NFS exports...")
        command = ["showmount", "-e", self.target]
        returncode, stdout, stderr = run_command(command, timeout=30)

        if returncode == 0 and stdout:
            Console.finding("NFS", "Exports found:")
            print(stdout)

            # Parse exports
            lines = stdout.strip().split("\n")[1:]  # Skip header
            for line in lines:
                if line.strip():
                    parts = line.split()
                    if parts:
                        share = parts[0]
                        access = parts[1] if len(parts) > 1 else "*"
                        self.session.add_finding(Finding(
                            category="nfs",
                            title=f"NFS Export: {share}",
                            description=f"NFS share {share} accessible to {access}",
                            severity="medium" if access == "*" else "low",
                            data={"share": share, "access": access}
                        ))

            # Save to file
            nfs_file = self.output_dir / "nfs_exports.txt"
            safe_write_file(nfs_file, stdout)

            # Offer to mount
            if self.config.interactive:
                Console.warning("To mount NFS share: sudo mount -t nfs {target}:/share /mnt/nfs -o nolock")
        else:
            Console.info("No NFS exports found or showmount failed")

        # Nmap NFS scripts
        output_file = self.output_dir / "nfs_nmap.txt"
        run_nmap_scripts(self.target, NMAP_SCRIPTS["nfs"], 2049, output_file, timeout=TIMEOUTS["standard"])

    def _enum_smtp(self):
        """Enumerate SMTP service."""
        Console.subheader("SMTP Enumeration")

        # Find which SMTP port is open
        smtp_port = None
        for port in [25, 465, 587]:
            if self.session.has_port(port):
                smtp_port = port
                break

        if not smtp_port:
            return

        Console.info(f"Checking SMTP on port {smtp_port}...")

        # Nmap SMTP scripts
        output_file = self.output_dir / "smtp_enum.txt"
        returncode, stdout, stderr = run_nmap_scripts(
            self.target, NMAP_SCRIPTS["smtp"], smtp_port, output_file, timeout=TIMEOUTS["extended"]
        )

        if returncode == 0:
            Console.success(f"SMTP enumeration saved to {output_file}")

            # Check for user enumeration
            if "smtp-enum-users" in stdout:
                self.session.add_finding(Finding(
                    category="smtp",
                    title="SMTP User Enumeration Possible",
                    description="VRFY or EXPN commands may allow user enumeration",
                    severity="low",
                ))

        # Interactive: User enumeration
        if self.config.interactive:
            if Console.confirm("Attempt SMTP user enumeration?", default=False):
                Console.warning("Manual step: smtp-user-enum -M VRFY -U users.txt -t {target}")
                self.session.add_note("SMTP user enumeration requested")

    def _enum_dns(self):
        """Enumerate DNS service."""
        Console.subheader("DNS Enumeration (Port 53)")

        # Zone transfer attempt
        Console.info("Attempting zone transfer...")

        if self.config.domain:
            domain = self.config.domain
        else:
            domain = Console.prompt("Enter domain name for zone transfer", default="")

        if domain:
            try:
                validate_domain(domain)
            except ValueError as e:
                Console.error(str(e))
                domain = ""

        if domain:
            command = ["dig", "axfr", f"@{self.target}", domain]
            returncode, stdout, stderr = run_command(command, timeout=TIMEOUTS["quick"] * 2)

            if returncode == 0 and "XFR size" in stdout:
                self.session.add_finding(Finding(
                    category="dns",
                    title="DNS Zone Transfer Allowed",
                    description=f"Zone transfer succeeded for {domain}",
                    severity="high",
                    data={"domain": domain}
                ))
                Console.success("Zone transfer SUCCESS!")

                # Save results (sanitize domain for filename)
                safe_domain = _sanitize_dirname(domain)
                zone_file = self.output_dir / f"zone_transfer_{safe_domain}.txt"
                safe_write_file(zone_file, stdout)
                Console.success(f"Zone data saved to {zone_file}")
            else:
                Console.info("Zone transfer denied or failed")

        # Nmap DNS scripts
        output_file = self.output_dir / "dns_enum.txt"
        run_nmap_scripts(self.target, NMAP_SCRIPTS["dns"], 53, output_file, timeout=TIMEOUTS["standard"])

    def _enum_mysql(self):
        """Enumerate MySQL service."""
        Console.subheader("MySQL Enumeration (Port 3306)")

        # Nmap MySQL scripts
        output_file = self.output_dir / "mysql_enum.txt"
        returncode, stdout, stderr = run_nmap_scripts(
            self.target, NMAP_SCRIPTS["mysql"], 3306, output_file, timeout=TIMEOUTS["standard"]
        )

        if returncode == 0:
            Console.success(f"MySQL enumeration saved to {output_file}")

            if "Empty password" in stdout or "mysql-empty-password" in stdout:
                self.session.add_finding(Finding(
                    category="mysql",
                    title="MySQL Empty Password",
                    description="MySQL root account may have empty password",
                    severity="critical",
                ))
                self.session.add_credential(Credential(
                    username="root",
                    password="",
                    source="mysql-empty-password",
                ))

    def _enum_postgresql(self):
        """Enumerate PostgreSQL service."""
        Console.subheader("PostgreSQL Enumeration (Port 5432)")

        Console.info("Checking PostgreSQL...")
        # Basic nmap scan
        output_file = self.output_dir / "postgresql_enum.txt"
        command = [
            "nmap", "-sV", "--script", "pgsql-brute",
            "-p", "5432", "-oN", str(output_file),
            self.target
        ]
        returncode, stdout, stderr = run_command(command, timeout=60)

        if returncode == 0:
            Console.success(f"PostgreSQL enumeration saved to {output_file}")

    def _enum_redis(self):
        """Enumerate Redis service."""
        Console.subheader("Redis Enumeration (Port 6379)")

        Console.info("Checking Redis for unauthenticated access...")

        # Try to connect without auth
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((self.target, 6379))
            sock.send(b"INFO\r\n")
            response = sock.recv(4096).decode()

            if "redis_version" in response:
                self.session.add_finding(Finding(
                    category="redis",
                    title="Redis Unauthenticated Access",
                    description="Redis allows unauthenticated access - potential RCE",
                    severity="critical",
                ))
                Console.success("Redis allows unauthenticated access!")

                # Save info
                redis_file = self.output_dir / "redis_info.txt"
                safe_write_file(redis_file, response)

        except Exception as e:
            Console.info(f"Redis requires authentication or is not accessible: {e}")
        finally:
            if sock:
                sock.close()

    def _enum_mongodb(self):
        """Enumerate MongoDB service."""
        Console.subheader("MongoDB Enumeration (Port 27017)")

        Console.info("Checking MongoDB for unauthenticated access...")

        # Try to list databases
        command = ["mongosh", "--host", self.target, "--eval", "db.adminCommand('listDatabases')", "--quiet"]
        returncode, stdout, stderr = run_command(command, timeout=15)

        if returncode == 0 and "databases" in stdout:
            self.session.add_finding(Finding(
                category="mongodb",
                title="MongoDB Unauthenticated Access",
                description="MongoDB allows unauthenticated access",
                severity="critical",
            ))
            Console.success("MongoDB allows unauthenticated access!")

            # Save output
            mongo_file = self.output_dir / "mongodb_databases.txt"
            safe_write_file(mongo_file, stdout)
        else:
            Console.info("MongoDB requires authentication")

    def _print_summary(self):
        """Print enumeration summary."""
        print_module_summary("Linux Recon Summary", self.session)


def run_linux_recon(session: ReconSession, interactive: bool = True) -> ReconSession:
    """
    Convenience function to run Linux recon.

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

    recon = LinuxRecon(config, session)
    return recon.run()
