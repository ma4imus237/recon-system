"""
Web Application Reconnaissance Module

Directory enumeration, technology fingerprinting, and CMS detection.
"""

import re
import json
from pathlib import Path

from .base import ReconModule
from .config import Config, WORDLISTS, TIMEOUTS
from .utils import (
    Console,
    ReconSession,
    Finding,
    Credential,
    TIMEOUT_RC,
    run_command,
    safe_write_file,
)


class WebRecon(ReconModule):
    """
    Web application reconnaissance.

    Performs directory enumeration, technology fingerprinting,
    and CMS-specific scanning.
    """

    MODULE_NAME = "Web Recon"
    REQUIRED_TOOLS = ["curl", "gobuster", "whatweb"]
    OUTPUT_SUBDIR = "web"

    def __init__(self, config: Config, session: ReconSession, port: int = 80):
        super().__init__(config, session)
        self.port = port
        self.ssl = port in [443, 8443]
        self.base_url = f"{'https' if self.ssl else 'http'}://{self.target}:{port}"

        # Detected technologies
        self.technologies: dict = {}
        self.cms: str = ""

    def run(self) -> ReconSession:
        """Run web application reconnaissance."""
        Console.header(f"Web Reconnaissance: {self.base_url}")

        # Phase 1: Basic checks
        self._check_robots_txt()
        self._check_sitemap()

        # Phase 2: Technology fingerprinting
        self._fingerprint_technology()

        # Phase 3: Directory enumeration
        if self.config.full_scan:
            Console.info("Full-scan mode: using large wordlist for directory enumeration")
            self._enumerate_directories(WORDLISTS["directory_large"])
            Console.info("Full-scan mode: running feroxbuster (recursive)...")
            self._enumerate_directories_ferox(WORDLISTS["directory_large"])
        elif self.config.interactive:
            wordlist_choice = Console.menu(
                "Select wordlist for directory enumeration:",
                [
                    "Small (common.txt - faster)",
                    "Medium (directory-list-2.3-medium.txt)",
                    "Skip directory enumeration"
                ]
            )
            match wordlist_choice:
                case 0:
                    self._enumerate_directories(WORDLISTS["directory_small"])
                case 1:
                    self._enumerate_directories(WORDLISTS["directory_large"])
                case 2:
                    Console.info("Skipping directory enumeration")
        else:
            self._enumerate_directories(WORDLISTS["directory_small"])

        # Phase 4: CMS-specific scanning
        if self.cms:
            self._cms_specific_scan()

        # Phase 5: Additional checks
        self._check_common_files()

        # Phase 6: VHOST enumeration
        if self.config.full_scan:
            Console.info("Full-scan mode: running VHOST enumeration with baseline filter...")
            self._enumerate_vhosts_filtered()
        elif self.config.interactive:
            if Console.confirm("Run VHOST enumeration?", default=False):
                self._enumerate_vhosts()

        # Phase 7: Vulnerability scanning
        if self.config.full_scan:
            Console.info("Full-scan mode: running Nikto scan...")
            self._run_nikto()
        elif self.config.interactive:
            if Console.confirm("Run Nikto vulnerability scan?", default=False):
                self._run_nikto()

        # Print summary
        self.summarize()

        # Save session
        self.session.save()

        return self.session

    def _check_robots_txt(self):
        """Check for robots.txt."""
        Console.info("Checking robots.txt...")

        command = ["curl", "-s", "-k", f"{self.base_url}/robots.txt"]
        returncode, stdout, stderr = run_command(command, timeout=15)

        if returncode == 0 and stdout and "404" not in stdout.lower() and "not found" not in stdout.lower():
            Console.finding("WEB", "robots.txt found:")

            # Save to file
            robots_file = self.output_dir / "robots.txt"
            safe_write_file(robots_file, stdout)

            # Parse interesting entries
            disallowed = re.findall(r"Disallow:\s*(.+)", stdout)
            if disallowed:
                Console.finding("WEB", f"Disallowed paths ({len(disallowed)}):")
                for path in disallowed[:10]:
                    print(f"    {path.strip()}")

                self.session.add_finding(Finding(
                    category="web",
                    title="robots.txt Found",
                    description=f"robots.txt contains {len(disallowed)} disallowed paths",
                    severity="info",
                    data={"disallowed": [p.strip() for p in disallowed]}
                ))
        else:
            Console.info("No robots.txt found")

    def _check_sitemap(self):
        """Check for sitemap.xml."""
        Console.info("Checking sitemap.xml...")

        for sitemap_path in ["/sitemap.xml", "/sitemap_index.xml", "/sitemap/"]:
            command = ["curl", "-s", "-k", f"{self.base_url}{sitemap_path}"]
            returncode, stdout, stderr = run_command(command, timeout=15)

            if returncode == 0 and "<?xml" in stdout:
                Console.finding("WEB", f"Sitemap found: {sitemap_path}")

                # Save to file
                sitemap_file = self.output_dir / "sitemap.xml"
                safe_write_file(sitemap_file, stdout)

                # Count URLs
                urls = re.findall(r"<loc>(.+?)</loc>", stdout)
                if urls:
                    Console.finding("WEB", f"Contains {len(urls)} URLs")
                    self.session.add_finding(Finding(
                        category="web",
                        title="Sitemap Found",
                        description=f"Sitemap contains {len(urls)} URLs",
                        severity="info",
                    ))
                break

    def _fingerprint_technology(self):
        """Fingerprint web technologies."""
        Console.subheader("Technology Fingerprinting")

        # WhatWeb
        Console.info("Running WhatWeb...")
        output_file = self.output_dir / "whatweb.json"
        command = [
            "whatweb", "-a", "3",  # Aggression level 3
            "--log-json", str(output_file),
            self.base_url
        ]
        returncode, stdout, stderr = run_command(command, timeout=60)

        if returncode == 0:
            Console.success("WhatWeb scan complete")

            # Parse JSON output
            try:
                with open(output_file) as f:
                    for line in f:
                        try:
                            data = json.loads(line)
                            plugins = data.get("plugins", {})
                            for name, info in plugins.items():
                                if info:
                                    version = ""
                                    if isinstance(info, dict):
                                        version = info.get("version", [""])[0] if info.get("version") else ""
                                    self.technologies[name] = version
                        except json.JSONDecodeError as e:
                            from .utils import get_logger
                            logger = get_logger()
                            if logger:
                                logger.parse_error("whatweb-line", str(e))
                            continue
            except (json.JSONDecodeError, OSError, KeyError) as e:
                Console.error(f"Failed to parse WhatWeb output: {e}")
                from .utils import get_logger
                logger = get_logger()
                if logger:
                    logger.parse_error("whatweb", str(e))

            # Print detected technologies
            if self.technologies:
                Console.finding("WEB", "Technologies detected:")
                for tech, version in self.technologies.items():
                    version_str = f" ({version})" if version else ""
                    print(f"    {tech}{version_str}")

        # Detect CMS
        self._detect_cms()

        # Check headers
        Console.info("Checking HTTP headers...")
        command = ["curl", "-s", "-k", "-I", self.base_url]
        returncode, stdout, stderr = run_command(command, timeout=15)

        if returncode == 0 and stdout:
            headers_file = self.output_dir / "headers.txt"
            safe_write_file(headers_file, stdout)

            # Check for interesting headers
            self._analyze_headers(stdout)

    def _detect_cms(self):
        """Detect CMS from technologies."""
        cms_indicators = {
            "WordPress": ["WordPress", "wp-content", "wp-includes"],
            "Joomla": ["Joomla", "com_content"],
            "Drupal": ["Drupal"],
            "Magento": ["Magento"],
            "PrestaShop": ["PrestaShop"],
        }

        for cms, indicators in cms_indicators.items():
            for indicator in indicators:
                if indicator in self.technologies:
                    self.cms = cms
                    Console.finding("WEB", f"CMS Detected: {cms}")
                    self.session.add_finding(Finding(
                        category="web",
                        title=f"CMS Detected: {cms}",
                        description=f"{cms} content management system detected",
                        severity="info",
                        data={"cms": cms}
                    ))
                    return

        # Check for common CMS files
        cms_files = {
            "WordPress": ["/wp-login.php", "/wp-admin/"],
            "Joomla": ["/administrator/", "/components/"],
            "Drupal": ["/user/login", "/core/"],
        }

        for cms, files in cms_files.items():
            for file_path in files:
                command = ["curl", "-s", "-k", "-o", "/dev/null", "-w", "%{http_code}",
                          f"{self.base_url}{file_path}"]
                returncode, stdout, stderr = run_command(command, timeout=10)

                if stdout.strip() in ["200", "301", "302", "403"]:
                    self.cms = cms
                    Console.finding("WEB", f"CMS Detected: {cms} (via {file_path})")
                    return

    def _analyze_headers(self, headers: str):
        """Analyze HTTP headers for security issues."""
        headers_lower = headers.lower()

        # Check for missing security headers
        security_headers = {
            "x-frame-options": "X-Frame-Options (Clickjacking protection)",
            "x-content-type-options": "X-Content-Type-Options (MIME sniffing)",
            "x-xss-protection": "X-XSS-Protection",
            "content-security-policy": "Content-Security-Policy",
            "strict-transport-security": "HSTS",
        }

        missing = []
        for header, name in security_headers.items():
            if header not in headers_lower:
                missing.append(name)

        if missing:
            self.session.add_finding(Finding(
                category="web",
                title="Missing Security Headers",
                description=f"Missing: {', '.join(missing)}",
                severity="low",
                data={"missing_headers": missing}
            ))

        # Check for server version disclosure
        server_match = re.search(r"Server:\s*(.+)", headers, re.IGNORECASE)
        if server_match:
            server = server_match.group(1).strip()
            Console.finding("WEB", f"Server: {server}")
            if any(v in server for v in ["Apache/", "nginx/", "IIS/"]):
                self.session.add_finding(Finding(
                    category="web",
                    title="Server Version Disclosed",
                    description=f"Server header reveals: {server}",
                    severity="low",
                ))

        # Check for X-Powered-By
        powered_match = re.search(r"X-Powered-By:\s*(.+)", headers, re.IGNORECASE)
        if powered_match:
            powered = powered_match.group(1).strip()
            Console.finding("WEB", f"X-Powered-By: {powered}")

    def _enumerate_directories(self, wordlist: str):
        """Enumerate directories with gobuster."""
        Console.subheader("Directory Enumeration")

        if not Path(wordlist).exists():
            Console.error(f"Wordlist not found: {wordlist}")
            return

        Console.info(f"Running gobuster with {Path(wordlist).name}...")
        output_file = self.output_dir / "gobuster.txt"

        command = [
            "gobuster", "dir",
            "-u", self.base_url,
            "-w", wordlist,
            "-o", str(output_file),
            "-t", "50",  # Threads
            "-q",  # Quiet mode
            "--no-error",
        ]

        if self.ssl:
            command.append("-k")  # Skip TLS verification

        # Add extensions based on detected technology
        extensions = self._get_extensions()
        if extensions:
            command.extend(["-x", ",".join(extensions)])
            Console.info(f"Using extensions: {', '.join(extensions)}")

        returncode, stdout, stderr = run_command(command, timeout=600)

        if returncode == 0:
            Console.success(f"Directory enumeration complete. Results saved to {output_file}")
        elif returncode == TIMEOUT_RC:
            Console.warning("Gobuster timed out, parsing partial results...")
        else:
            Console.error(f"Gobuster failed (rc={returncode}): {stderr}")

        # Always try to parse the output file (partial results from timeouts
        # are still valuable).
        if output_file.exists():
            with open(output_file) as f:
                results = f.read()

            # Count findings
            lines = [l for l in results.strip().split("\n") if l.strip()]
            Console.finding("WEB", f"Found {len(lines)} paths")

            # Show interesting findings
            interesting = [l for l in lines if any(x in l.lower() for x in
                ["admin", "backup", "config", "upload", "api", "login", "dashboard"])]
            if interesting:
                Console.finding("WEB", "Interesting paths:")
                for path in interesting[:10]:
                    print(f"    {path}")

    def _get_extensions(self) -> list[str]:
        """Determine file extensions based on detected technology."""
        extensions = ["txt", "bak", "old"]

        # PHP-based
        if any(t in self.technologies for t in ["PHP", "WordPress", "Joomla", "Drupal"]):
            extensions.extend(["php", "php5", "phtml", "inc"])

        # ASP/.NET
        if any(t in self.technologies for t in ["ASP.NET", "IIS", "Microsoft"]):
            extensions.extend(["asp", "aspx", "ashx", "asmx", "config"])

        # Java
        if any(t in self.technologies for t in ["Java", "Tomcat", "JSP"]):
            extensions.extend(["jsp", "jspx", "do", "action"])

        # Python
        if any(t in self.technologies for t in ["Python", "Django", "Flask"]):
            extensions.extend(["py", "pyc"])

        return list(set(extensions))

    def _cms_specific_scan(self):
        """Run CMS-specific scanning."""
        Console.subheader(f"CMS-Specific Scan: {self.cms}")

        match self.cms:
            case "WordPress":
                self._scan_wordpress()
            case "Joomla":
                self._scan_joomla()
            case "Drupal":
                self._scan_drupal()
            case _:
                Console.info(f"No specific scanner for {self.cms}")

    def _scan_wordpress(self):
        """Scan WordPress installation."""
        Console.info("Running WPScan...")
        output_file = self.output_dir / "wpscan.txt"

        command = [
            "wpscan",
            "--url", self.base_url,
            "-e", "ap,at,u",  # All plugins, themes, users
            "--output", str(output_file),
            "--format", "cli",
        ]

        if self.ssl:
            command.append("--disable-tls-checks")

        returncode, stdout, stderr = run_command(command, timeout=300)

        if returncode == 0:
            Console.success(f"WPScan complete. Results saved to {output_file}")

            # Parse for interesting findings
            if output_file.exists():
                with open(output_file) as f:
                    content = f.read()

                # Check for vulnerabilities
                if "vulnerable" in content.lower():
                    self.session.add_finding(Finding(
                        category="web",
                        title="WordPress Vulnerabilities Found",
                        description="WPScan found vulnerable plugins/themes",
                        severity="high",
                    ))
                    Console.warning("Vulnerabilities found! Check wpscan.txt")

                # Extract users
                users = re.findall(r"User\(s\) Identified:.*?(?=\n\n|\Z)", content, re.DOTALL)
                if users:
                    Console.finding("WEB", "WordPress users identified - check wpscan.txt")
        else:
            Console.error(f"WPScan failed: {stderr}")

    def _scan_joomla(self):
        """Scan Joomla installation."""
        Console.info("Running joomscan...")
        output_file = self.output_dir / "joomscan.txt"

        command = ["joomscan", "-u", self.base_url]
        returncode, stdout, stderr = run_command(command, timeout=300)

        if returncode == 0 and stdout:
            safe_write_file(output_file, stdout)
            Console.success(f"Joomscan complete. Results saved to {output_file}")
        else:
            Console.warning("joomscan not available or failed")

    def _scan_drupal(self):
        """Scan Drupal installation."""
        Console.info("Running droopescan...")
        output_file = self.output_dir / "droopescan.txt"

        command = ["droopescan", "scan", "drupal", "-u", self.base_url]
        returncode, stdout, stderr = run_command(command, timeout=300)

        if returncode == 0 and stdout:
            safe_write_file(output_file, stdout)
            Console.success(f"Droopescan complete. Results saved to {output_file}")
        else:
            Console.warning("droopescan not available or failed")

    def _check_common_files(self):
        """Check for common interesting files."""
        Console.info("Checking for common files...")

        common_files = [
            "/.git/HEAD",
            "/.svn/entries",
            "/.env",
            "/config.php",
            "/wp-config.php.bak",
            "/web.config",
            "/.htaccess",
            "/backup.zip",
            "/backup.sql",
            "/database.sql",
            "/phpinfo.php",
            "/info.php",
            "/server-status",
            "/server-info",
            "/.DS_Store",
            "/crossdomain.xml",
            "/clientaccesspolicy.xml",
        ]

        found = []
        for file_path in common_files:
            command = ["curl", "-s", "-k", "-o", "/dev/null", "-w", "%{http_code}",
                      f"{self.base_url}{file_path}"]
            returncode, stdout, stderr = run_command(command, timeout=5)

            if stdout.strip() == "200":
                found.append(file_path)
                Console.success(f"Found: {file_path}")

                # Special handling for git
                if "/.git" in file_path:
                    self.session.add_finding(Finding(
                        category="web",
                        title="Git Repository Exposed",
                        description="Git repository is publicly accessible - source code leak",
                        severity="high",
                        data={"path": file_path}
                    ))

                # Special handling for env files
                if ".env" in file_path:
                    self.session.add_finding(Finding(
                        category="web",
                        title="Environment File Exposed",
                        description=".env file accessible - may contain secrets",
                        severity="critical",
                        data={"path": file_path}
                    ))

        if found:
            files_file = self.output_dir / "common_files.txt"
            safe_write_file(files_file, "\n".join(found))

    def _enumerate_directories_ferox(self, wordlist: str):
        """Recursive directory enumeration with feroxbuster (full-scan mode)."""
        Console.subheader("Recursive Directory Enumeration (feroxbuster)")

        if not Path(wordlist).exists():
            Console.error(f"Wordlist not found: {wordlist}")
            return

        output_file = self.output_dir / f"feroxbuster_{self.port}.txt"
        command = [
            "feroxbuster",
            "-u", self.base_url,
            "-w", wordlist,
            "-o", str(output_file),
            "-t", "50",
            "--no-state",
        ]

        # Add extensions
        extensions = self._get_extensions()
        if extensions:
            command.extend(["-x", ",".join(extensions)])

        if self.ssl:
            command.append("-k")

        Console.info(f"Running feroxbuster on {self.base_url}...")
        returncode, stdout, stderr = run_command(command, timeout=900)

        if returncode == 0:
            Console.success(f"Feroxbuster complete. Results saved to {output_file}")
        elif returncode == TIMEOUT_RC:
            Console.warning("Feroxbuster timed out, partial results may be available")
        else:
            Console.warning(f"Feroxbuster finished with rc={returncode}")

    def _enumerate_vhosts_filtered(self):
        """VHOST enumeration with baseline response filtering (full-scan mode)."""
        Console.info("Getting baseline response size for VHOST filtering...")

        hostname = self.session.hostname or self.target
        # Get baseline response size for a random unlikely hostname
        command = [
            "curl", "-s", "-k", "-o", "/dev/null", "-w", "%{size_download}",
            "-H", f"Host: unlikely-random-vhost-baseline-test.{hostname}",
            self.base_url,
        ]
        rc, stdout, _ = run_command(command, timeout=10)
        baseline_size = stdout.strip() if rc == 0 else ""

        wordlist = WORDLISTS.get("subdomains_small", "")
        if not Path(wordlist).exists():
            Console.error(f"Wordlist not found: {wordlist}")
            return

        output_file = self.output_dir / f"vhosts_{self.port}.txt"
        command = [
            "gobuster", "vhost",
            "-u", self.base_url,
            "-w", wordlist,
            "-o", str(output_file),
            "-t", "50",
        ]

        if baseline_size and baseline_size.isdigit():
            command.extend(["--exclude-length", baseline_size])
            Console.info(f"Filtering baseline response size: {baseline_size} bytes")

        if self.ssl:
            command.append("-k")

        Console.info("Running VHOST enumeration...")
        returncode, stdout, stderr = run_command(command, timeout=600)

        if returncode == 0:
            Console.success(f"VHOST enumeration complete. Results saved to {output_file}")

    def _enumerate_vhosts(self):
        """Enumerate virtual hosts."""
        Console.info("Enumerating virtual hosts...")

        wordlist = WORDLISTS.get("subdomains_small", "")
        if not Path(wordlist).exists():
            Console.error(f"Wordlist not found: {wordlist}")
            return

        output_file = self.output_dir / "vhosts.txt"

        command = [
            "gobuster", "vhost",
            "-u", self.base_url,
            "-w", wordlist,
            "-o", str(output_file),
            "-t", "50",
        ]

        if self.ssl:
            command.append("-k")

        Console.info("This may take a while...")
        returncode, stdout, stderr = run_command(command, timeout=600)

        if returncode == 0:
            Console.success(f"VHOST enumeration complete. Results saved to {output_file}")

    def _run_nikto(self):
        """Run Nikto vulnerability scanner."""
        Console.info("Running Nikto (this may take a while)...")

        output_file = self.output_dir / "nikto.txt"
        command = [
            "nikto",
            "-h", self.base_url,
            "-output", str(output_file),
            "-Format", "txt",
        ]

        if self.ssl:
            command.extend(["-ssl"])

        returncode, stdout, stderr = run_command(command, timeout=900)  # 15 min

        if returncode == 0:
            Console.success(f"Nikto scan complete. Results saved to {output_file}")

            # Check for high-severity findings
            if output_file.exists():
                with open(output_file) as f:
                    content = f.read()

                if "OSVDB" in content:
                    self.session.add_finding(Finding(
                        category="web",
                        title="Nikto Found Vulnerabilities",
                        description="Nikto identified potential vulnerabilities - review nikto.txt",
                        severity="medium",
                    ))

    def summarize(self):
        """Print web recon summary."""
        Console.header("Web Recon Summary")

        Console.info(f"Target: {self.base_url}")

        if self.technologies:
            Console.subheader("Technologies")
            for tech, version in self.technologies.items():
                version_str = f" {version}" if version else ""
                print(f"    {tech}{version_str}")

        if self.cms:
            Console.info(f"CMS: {self.cms}")

        # Findings
        web_findings = [f for f in self.session.findings if f.category == "web"]
        if web_findings:
            Console.subheader("Findings")
            for finding in web_findings:
                severity_prefix = {
                    "critical": "!!!",
                    "high": "!!",
                    "medium": "!",
                    "low": "*",
                    "info": "-"
                }.get(finding.severity, "-")
                print(f"  [{severity_prefix}] {finding.title}")


def run_web_recon(
    session: ReconSession,
    port: int = 80,
    interactive: bool = True
) -> ReconSession:
    """
    Convenience function to run web recon.

    Args:
        session: Existing ReconSession
        port: Web server port
        interactive: Whether to prompt for user input

    Returns:
        Updated ReconSession
    """
    config = Config(
        target=session.target,
        output_dir=session.output_dir.parent,
        interactive=interactive,
    )

    recon = WebRecon(config, session, port=port)
    return recon.run()
