"""
Initial Reconnaissance Module

Port scanning and service detection using nmap.
"""

from pathlib import Path

from .base import ReconModule
from .config import Config, AD_INDICATOR_PORTS, WEB_PORTS
from .utils import (
    Console,
    ReconSession,
    PortInfo,
    run_command,
    fix_ownership,
    parse_nmap_xml,
    detect_os,
    detect_ad_environment,
)


class InitialRecon(ReconModule):
    """
    Initial reconnaissance phase.

    Performs port scanning and OS detection to determine
    next steps in the recon process.
    """

    MODULE_NAME = "Initial Recon"
    REQUIRED_TOOLS = ["nmap"]
    OUTPUT_SUBDIR = "nmap"

    def __init__(self, config: Config, session: ReconSession):
        super().__init__(config, session)

    def run(self) -> ReconSession:
        """Run the complete initial recon phase."""
        Console.header(f"Initial Reconnaissance: {self.target}")

        # Phase 1: Quick TCP scan
        Console.info("Starting quick TCP scan (top 1000 ports)...")
        self._quick_tcp_scan()

        # Phase 2: Full TCP scan
        if self.config.full_scan:
            Console.info("Full-scan mode: running full TCP scan...")
            self._full_tcp_scan()
        elif self.config.interactive:
            if Console.confirm("Run full TCP port scan (all 65535 ports)?"):
                Console.info("Starting full TCP scan...")
                self._full_tcp_scan()
        else:
            Console.info("Starting full TCP scan...")
            self._full_tcp_scan()

        # Phase 3: UDP scan
        if self.config.full_scan:
            Console.info("Full-scan mode: running UDP scan (top 100 ports)...")
            self._udp_scan(top_ports=100)
        elif self.config.scan_udp:
            Console.info("Starting UDP scan (top 20 ports)...")
            self._udp_scan()
        elif self.config.interactive:
            if Console.confirm("Run UDP scan (top 20 ports)?", default=False):
                Console.info("Starting UDP scan...")
                self._udp_scan()

        # Analyze results
        self._analyze_results()

        # Save session
        self.session.save()

        return self.session

    def _quick_tcp_scan(self):
        """Quick TCP scan of top 1000 ports."""
        output_base = self.output_dir / "quick"

        command = [
            "nmap",
            "-sC",  # Default scripts
            "-sV",  # Version detection
            "-oA", str(output_base),  # All output formats
            "--min-rate", str(self.config.nmap_rate),
            self.target,
        ]

        Console.info(f"Running: {' '.join(command)}")
        returncode, stdout, stderr = run_command(command, timeout=600)

        if returncode == 0:
            # Parse XML output
            xml_file = Path(f"{output_base}.xml")
            if xml_file.exists():
                ports = parse_nmap_xml(xml_file)
                for port in ports:
                    if port.state == "open":
                        self.session.add_port(port)
                        Console.success(f"Found: {port}")
            Console.success(f"Quick scan complete. Found {len(self.session.ports)} open ports.")
        else:
            Console.error(f"Scan failed: {stderr}")

    def _full_tcp_scan(self):
        """Full TCP scan of all 65535 ports."""
        output_base = self.output_dir / "alltcp"

        command = [
            "nmap",
            "-p-",  # All ports
            "-sS",  # SYN scan (needs root)
            "--min-rate", str(self.config.nmap_rate),
            "-oA", str(output_base),
            self.target,
        ]

        Console.info(f"Running: {' '.join(command)}")
        returncode, stdout, stderr = run_command(command, timeout=1200, sudo=True)  # 20 min timeout
        fix_ownership(self.output_dir)  # Fix root-owned nmap output files

        if returncode == 0:
            xml_file = Path(f"{output_base}.xml")
            if xml_file.exists():
                ports = parse_nmap_xml(xml_file)
                existing_ports = {p.port for p in self.session.ports}

                new_ports = []
                for port in ports:
                    if port.state == "open" and port.port not in existing_ports:
                        new_ports.append(port)

                if new_ports:
                    Console.warning(f"Found {len(new_ports)} additional ports!")
                    # Run service detection on new ports
                    self._scan_specific_ports([p.port for p in new_ports])
                else:
                    Console.info("No additional ports found.")
        else:
            Console.error(f"Full scan failed: {stderr}")

    def _scan_specific_ports(self, ports: list[int]):
        """Run service detection on specific ports."""
        if not ports:
            return

        output_base = self.output_dir / "targeted"
        port_str = ",".join(str(p) for p in ports)

        command = [
            "nmap",
            "-sC",
            "-sV",
            "-p", port_str,
            "-oA", str(output_base),
            self.target,
        ]

        Console.info(f"Running service detection on ports: {port_str}")
        returncode, stdout, stderr = run_command(command, timeout=600)

        if returncode == 0:
            xml_file = Path(f"{output_base}.xml")
            if xml_file.exists():
                ports_info = parse_nmap_xml(xml_file)
                for port in ports_info:
                    if port.state == "open":
                        self.session.add_port(port)
                        Console.success(f"Found: {port}")

    def _udp_scan(self, top_ports: int = 20):
        """UDP scan of top N ports."""
        output_base = self.output_dir / "udp"

        command = [
            "nmap",
            "-sU",  # UDP scan (needs root)
            "--top-ports", str(top_ports),
            "-oA", str(output_base),
            self.target,
        ]

        Console.info(f"Running: {' '.join(command)}")
        returncode, stdout, stderr = run_command(command, timeout=600, sudo=True)
        fix_ownership(self.output_dir)  # Fix root-owned nmap output files

        if returncode == 0:
            xml_file = Path(f"{output_base}.xml")
            if xml_file.exists():
                ports = parse_nmap_xml(xml_file)
                for port in ports:
                    if port.state == "open":
                        port.protocol = "udp"
                        self.session.add_port(port)
                        Console.success(f"Found UDP: {port}")

    def _analyze_results(self):
        """Analyze scan results and determine next steps."""
        Console.header("Analysis")

        if not self.session.ports:
            Console.error("No open ports found!")
            return

        # Detect OS
        self.session.os_type = detect_os(self.session.ports)
        Console.info(f"Detected OS: {self.session.os_type.upper()}")

        # Check for AD environment
        self.session.is_ad = detect_ad_environment(self.session.ports)
        if self.session.is_ad:
            Console.warning("Active Directory environment detected!")

        # Generate recommendations
        self._generate_recommendations()

        # Print port summary
        Console.subheader("Open Ports Summary")
        headers = ["Port", "Protocol", "Service", "Version"]
        rows = []
        for port in sorted(self.session.ports, key=lambda p: p.port):
            rows.append([
                str(port.port),
                port.protocol,
                port.service,
                port.version or port.product or "-"
            ])
        Console.table(headers, rows)

        # Print recommendations
        if self.session.next_steps:
            Console.subheader("Recommended Next Steps")
            for i, step in enumerate(self.session.next_steps, 1):
                print(f"  {i}. {step}")

    def _generate_recommendations(self):
        """Generate recommendations based on discovered services."""
        open_ports = self.session.get_open_ports()
        recommendations = []

        # Web services
        if any(p in open_ports for p in WEB_PORTS):
            recommendations.append("Run Web Recon module (HTTP/HTTPS detected)")

        # OS-specific
        match self.session.os_type:
            case "linux":
                recommendations.append("Run Linux Recon module")
                if 22 in open_ports:
                    recommendations.append("  - SSH enumeration available")
                if 21 in open_ports:
                    recommendations.append("  - FTP enumeration (check anonymous)")
                if 2049 in open_ports:
                    recommendations.append("  - NFS shares may be available")

            case "windows":
                recommendations.append("Run Windows Recon module")
                if 445 in open_ports:
                    recommendations.append("  - SMB enumeration (null session, shares)")
                if 135 in open_ports:
                    recommendations.append("  - RPC enumeration available")
                if 3389 in open_ports:
                    recommendations.append("  - RDP available (check vulnerabilities)")
                if 1433 in open_ports:
                    recommendations.append("  - MSSQL enumeration available")

        # Active Directory
        if self.session.is_ad:
            recommendations.append("Run AD Recon module (Kerberos, LDAP detected)")
            recommendations.append("  - User enumeration via Kerbrute")
            recommendations.append("  - AS-REP Roasting check")
            if self.session.credentials:
                recommendations.append("  - BloodHound collection (credentials available)")

        # Database services
        if 3306 in open_ports:
            recommendations.append("MySQL detected - check for default credentials")
        if 5432 in open_ports:
            recommendations.append("PostgreSQL detected - check for default credentials")
        if 27017 in open_ports:
            recommendations.append("MongoDB detected - check for unauthenticated access")
        if 6379 in open_ports:
            recommendations.append("Redis detected - check for unauthenticated access")

        # Additional services
        if 161 in open_ports:
            recommendations.append("SNMP detected - community string enumeration")
        if 1099 in open_ports:
            recommendations.append("Java RMI detected - check for deserialization attacks")
        if 2375 in open_ports or 2376 in open_ports:
            recommendations.append("Docker API detected - check for unauthenticated access")
        if 9200 in open_ports or 9300 in open_ports:
            recommendations.append("Elasticsearch detected - check for unauthenticated access")

        # Email services
        mail_ports = [25, 110, 143, 465, 587, 993, 995]
        if any(p in open_ports for p in mail_ports):
            recommendations.append("Mail services detected - user enumeration possible")

        # DNS
        if 53 in open_ports:
            recommendations.append("DNS detected - attempt zone transfer")

        self.session.next_steps = recommendations

    def suggest_modules(self) -> list[str]:
        """Return list of suggested modules to run next."""
        modules = []

        if self.session.os_type == "linux":
            modules.append("linux")
        elif self.session.os_type == "windows":
            modules.append("windows")

        # Check for web
        if any(p in self.session.get_open_ports() for p in WEB_PORTS):
            modules.append("web")

        # Check for AD
        if self.session.is_ad:
            modules.append("ad")

        # Check for additional services (SNMP, RMI, Docker, Elasticsearch)
        services_ports = [161, 1099, 2375, 2376, 9200, 9300]
        if any(p in self.session.get_open_ports() for p in services_ports):
            modules.append("services")

        return modules


def run_initial_recon(target: str, output_dir: Path, interactive: bool = True) -> ReconSession:
    """
    Convenience function to run initial recon.

    Args:
        target: Target IP or hostname
        output_dir: Base output directory
        interactive: Whether to prompt for user input

    Returns:
        ReconSession with results
    """
    config = Config(
        target=target,
        output_dir=output_dir,
        interactive=interactive,
    )

    target_dir = config.setup_target_directory()

    session = ReconSession(
        target=target,
        output_dir=target_dir,
    )

    recon = InitialRecon(config, session)
    return recon.run()
