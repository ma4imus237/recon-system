"""
Additional Service Enumeration Module

Covers services not in the Linux/Windows/Web/AD modules:
SNMP, Java RMI, Docker API, Elasticsearch, API Discovery.
"""

import json
import re
import shutil
from pathlib import Path

from .base import ReconModule
from .config import Config, NMAP_SCRIPTS, TIMEOUTS, WEB_PORTS
from .utils import (
    Console,
    ReconSession,
    Finding,
    run_command,
    run_nmap_scripts,
    safe_write_file,
)


class ServicesRecon(ReconModule):
    """Enumerate additional services: SNMP, RMI, Docker, Elasticsearch, APIs."""

    MODULE_NAME = "Services Recon"
    REQUIRED_TOOLS = ["nmap"]
    OUTPUT_SUBDIR = "services"

    def run(self) -> ReconSession:
        """Run additional service enumeration."""
        Console.header(f"Additional Services: {self.target}")
        open_ports = self.session.get_open_ports()

        # SNMP (UDP 161/162 or TCP 161)
        if 161 in open_ports or 162 in open_ports:
            self._enum_snmp()

        # Java RMI (TCP 1099)
        if 1099 in open_ports:
            self._enum_rmi()

        # Docker API (TCP 2375/2376)
        if 2375 in open_ports or 2376 in open_ports:
            self._enum_docker()

        # Elasticsearch (TCP 9200/9300)
        if 9200 in open_ports or 9300 in open_ports:
            self._enum_elasticsearch()

        # API Discovery on every web port
        for port in WEB_PORTS:
            if port in open_ports:
                self._check_api_endpoints(port)

        self.summarize()
        self.session.save()
        return self.session

    # ------------------------------------------------------------------
    # SNMP
    # ------------------------------------------------------------------

    def _enum_snmp(self):
        """Enumerate SNMP service (UDP 161)."""
        Console.subheader("SNMP Enumeration (Port 161)")

        # 1. Community string brute-force with onesixtyone
        if shutil.which("onesixtyone"):
            Console.info("Brute-forcing SNMP community strings...")
            communities = [
                "public", "private", "manager", "community",
                "cisco", "snmpd", "secret", "default",
            ]
            comm_file = self.output_dir / "_communities.txt"
            safe_write_file(comm_file, "\n".join(communities))

            command = ["onesixtyone", self.target, "-c", str(comm_file)]
            rc, stdout, stderr = run_command(command, timeout=30)

            if rc == 0 and stdout.strip():
                for line in stdout.splitlines():
                    if self.target in line and "[" in line:
                        match = re.search(r"\[(.+?)\]", line)
                        if match:
                            comm = match.group(1)
                            Console.success(f"SNMP community string found: {comm}")
                            self.session.add_finding(Finding(
                                category="snmp",
                                title=f"SNMP Community: {comm}",
                                description=f"SNMP community string '{comm}' is valid",
                                severity="high" if comm != "public" else "medium",
                                data={"community": comm},
                            ))
        else:
            Console.info("onesixtyone not found, skipping community brute-force")

        # 2. snmpwalk with 'public' community
        if shutil.which("snmpwalk"):
            Console.info("Running snmpwalk with 'public' community...")
            output_file = self.output_dir / "snmpwalk_public.txt"
            command = [
                "snmpwalk", "-v2c", "-c", "public",
                self.target, "1.3.6.1", "-t", "10", "-r", "1",
            ]
            rc, stdout, stderr = run_command(command, timeout=TIMEOUTS["standard"])

            if rc == 0 and stdout.strip() and "Timeout" not in stdout:
                safe_write_file(output_file, stdout)
                Console.success(f"SNMP walk saved to {output_file}")
                self.session.add_finding(Finding(
                    category="snmp",
                    title="SNMP Public Community Accessible",
                    description="SNMP responds to 'public' community string",
                    severity="high",
                ))
                self._parse_snmpwalk(stdout)
            else:
                Console.info("SNMP public community not accessible or timed out")
        else:
            Console.info("snmpwalk not found, skipping SNMP walk")

        # 3. snmp-check
        if shutil.which("snmp-check"):
            Console.info("Running snmp-check...")
            output_file = self.output_dir / "snmp_check.txt"
            command = ["snmp-check", self.target, "-c", "public"]
            rc, stdout, stderr = run_command(command, timeout=TIMEOUTS["standard"])
            if rc == 0 and stdout.strip():
                safe_write_file(output_file, stdout)
                Console.success(f"snmp-check saved to {output_file}")

        # 4. Nmap SNMP scripts as fallback
        output_file = self.output_dir / "snmp_nmap.txt"
        run_nmap_scripts(
            self.target,
            NMAP_SCRIPTS.get("snmp", "snmp-info"),
            "161",
            output_file,
            timeout=TIMEOUTS["standard"],
            extra_args=["-sU"],
        )

    def _parse_snmpwalk(self, content: str):
        """Extract interesting data from snmpwalk output."""
        # System description
        sys_desc = re.search(
            r"SNMPv2-MIB::sysDescr\.0 = STRING: (.+)", content
        )
        if sys_desc:
            Console.finding("SNMP", f"System: {sys_desc.group(1).strip()}")

        # Running processes (hrSWRunName)
        processes = re.findall(
            r'HOST-RESOURCES-MIB::hrSWRunName\.\d+ = STRING: "(.+?)"', content
        )
        if processes:
            unique = sorted(set(processes))
            self.session.add_finding(Finding(
                category="snmp",
                title=f"SNMP Running Processes ({len(unique)})",
                description=f"Processes: {', '.join(unique[:15])}",
                severity="medium",
                data={"processes": unique[:50]},
            ))

        # Network interfaces
        interfaces = re.findall(
            r"IF-MIB::ifDescr\.\d+ = STRING: (.+)", content
        )
        if interfaces:
            self.session.add_finding(Finding(
                category="snmp",
                title=f"SNMP Network Interfaces ({len(interfaces)})",
                description=f"Interfaces: {', '.join(interfaces[:10])}",
                severity="info",
                data={"interfaces": interfaces},
            ))

    # ------------------------------------------------------------------
    # Java RMI
    # ------------------------------------------------------------------

    def _enum_rmi(self):
        """Enumerate Java RMI service (port 1099)."""
        Console.subheader("Java RMI Enumeration (Port 1099)")

        output_file = self.output_dir / "rmi_nmap.txt"
        rc, stdout, stderr = run_nmap_scripts(
            self.target,
            NMAP_SCRIPTS.get("rmi", "rmi-dumpregistry,rmi-vuln-classloader"),
            1099,
            output_file,
            timeout=TIMEOUTS["standard"],
        )

        if rc == 0 and stdout:
            if "rmi-dumpregistry" in stdout:
                Console.success("RMI registry dump successful")
                self.session.add_finding(Finding(
                    category="rmi",
                    title="Java RMI Registry Accessible",
                    description="RMI registry is accessible - check for deserialization attacks",
                    severity="high",
                    data={"port": 1099},
                ))

            if "VULNERABLE" in stdout or "vuln-classloader" in stdout:
                self.session.add_finding(Finding(
                    category="rmi",
                    title="RMI Classloader Vulnerability",
                    description="RMI classloader may allow remote code execution via ysoserial",
                    severity="critical",
                ))

        Console.info("Manual: test with ysoserial (java -jar ysoserial.jar ...)")
        self.session.add_note(
            "Java RMI on 1099 - test with ysoserial for deserialization"
        )

    # ------------------------------------------------------------------
    # Docker API
    # ------------------------------------------------------------------

    def _enum_docker(self):
        """Enumerate Docker API (ports 2375/2376)."""
        Console.subheader("Docker API Enumeration")

        port = 2375 if self.session.has_port(2375) else 2376
        scheme = "https" if port == 2376 else "http"
        base_url = f"{scheme}://{self.target}:{port}"

        # Check API version
        Console.info(f"Checking Docker API at {base_url}...")
        command = [
            "curl", "-s", "-k", "--connect-timeout", "5",
            f"{base_url}/version",
        ]
        rc, stdout, stderr = run_command(command, timeout=15)

        if rc == 0 and stdout.strip():
            try:
                version_data = json.loads(stdout)
                docker_version = version_data.get("Version", "unknown")
                Console.success(
                    f"Docker API accessible! Version: {docker_version}"
                )
                self.session.add_finding(Finding(
                    category="docker",
                    title="Docker API Unauthenticated",
                    description=(
                        f"Docker API accessible without auth (v{docker_version})"
                        " - container escape possible"
                    ),
                    severity="critical",
                    data={"version": docker_version, "port": port},
                ))
                safe_write_file(
                    self.output_dir / "docker_version.json", stdout
                )
            except (json.JSONDecodeError, KeyError) as e:
                from .utils import get_logger
                logger = get_logger()
                if logger:
                    logger.parse_error("docker-version", str(e))

        # List containers
        command = [
            "curl", "-s", "-k", "--connect-timeout", "5",
            f"{base_url}/containers/json?all=true",
        ]
        rc, stdout, stderr = run_command(command, timeout=15)
        if rc == 0 and stdout.strip() and stdout.strip() != "null":
            safe_write_file(
                self.output_dir / "docker_containers.json", stdout
            )
            try:
                containers = json.loads(stdout)
                if containers:
                    Console.finding(
                        "Docker", f"{len(containers)} container(s) found"
                    )
                    self.session.add_finding(Finding(
                        category="docker",
                        title=f"Docker Containers ({len(containers)})",
                        description="Containers accessible via unauthenticated API",
                        severity="high",
                        data={"count": len(containers)},
                    ))
            except (json.JSONDecodeError, KeyError) as e:
                from .utils import get_logger
                logger = get_logger()
                if logger:
                    logger.parse_error("docker-containers", str(e))

        # List images
        command = [
            "curl", "-s", "-k", "--connect-timeout", "5",
            f"{base_url}/images/json",
        ]
        rc, stdout, stderr = run_command(command, timeout=15)
        if rc == 0 and stdout.strip():
            safe_write_file(self.output_dir / "docker_images.json", stdout)

        Console.info(
            f"Exploit: docker -H tcp://{self.target}:{port} "
            "run -v /:/host -it alpine chroot /host"
        )

    # ------------------------------------------------------------------
    # Elasticsearch
    # ------------------------------------------------------------------

    def _enum_elasticsearch(self):
        """Enumerate Elasticsearch (ports 9200/9300)."""
        Console.subheader("Elasticsearch Enumeration")

        port = 9200 if self.session.has_port(9200) else 9300
        base_url = f"http://{self.target}:{port}"

        # Check cluster info
        Console.info(f"Checking Elasticsearch at {base_url}...")
        command = [
            "curl", "-s", "--connect-timeout", "5", base_url,
        ]
        rc, stdout, stderr = run_command(command, timeout=15)

        if rc == 0 and "cluster_name" in stdout:
            Console.success("Elasticsearch accessible without authentication!")
            safe_write_file(
                self.output_dir / "elasticsearch_info.json", stdout
            )

            try:
                info = json.loads(stdout)
                version = info.get("version", {}).get("number", "unknown")
                cluster = info.get("cluster_name", "unknown")
                Console.finding(
                    "ES", f"Cluster: {cluster}, Version: {version}"
                )
                self.session.add_finding(Finding(
                    category="elasticsearch",
                    title="Elasticsearch Unauthenticated",
                    description=(
                        f"Cluster '{cluster}' v{version} accessible without auth"
                    ),
                    severity="high",
                    data={"version": version, "cluster": cluster},
                ))
            except (json.JSONDecodeError, KeyError) as e:
                from .utils import get_logger
                logger = get_logger()
                if logger:
                    logger.parse_error("elasticsearch-info", str(e))

            # List indices
            command = [
                "curl", "-s", "--connect-timeout", "5",
                f"{base_url}/_cat/indices?v",
            ]
            rc, stdout, stderr = run_command(command, timeout=15)
            if rc == 0 and stdout.strip():
                safe_write_file(
                    self.output_dir / "elasticsearch_indices.txt", stdout
                )
                lines = [
                    l for l in stdout.strip().splitlines() if l.strip()
                ]
                if len(lines) > 1:
                    Console.finding(
                        "ES", f"{len(lines) - 1} index(es) found"
                    )
                    self.session.add_finding(Finding(
                        category="elasticsearch",
                        title=f"Elasticsearch Indices ({len(lines) - 1})",
                        description=(
                            "Indices accessible - search for credentials "
                            "and sensitive data"
                        ),
                        severity="medium",
                        data={"indices_output": stdout[:500]},
                    ))

            # Search for passwords
            if self.config.interactive:
                if Console.confirm(
                    "Search Elasticsearch for 'password' strings?",
                    default=True,
                ):
                    command = [
                        "curl", "-s", "--connect-timeout", "10",
                        f"{base_url}/_search?q=password&size=20",
                    ]
                    rc, stdout, stderr = run_command(command, timeout=30)
                    if rc == 0 and stdout:
                        safe_write_file(
                            self.output_dir / "elasticsearch_passwords.json",
                            stdout,
                        )

    # ------------------------------------------------------------------
    # API Discovery
    # ------------------------------------------------------------------

    def _check_api_endpoints(self, port: int):
        """Check for common API documentation endpoints on a web port."""
        Console.info(f"Checking API endpoints on port {port}...")

        ssl = port in (443, 8443)
        scheme = "https" if ssl else "http"
        base = f"{scheme}://{self.target}:{port}"

        api_paths = [
            "/swagger.json",
            "/swagger/v1/swagger.json",
            "/api-docs",
            "/v2/api-docs",
            "/v3/api-docs",
            "/openapi.json",
            "/graphql",
            "/graphiql",
            "/_graphql",
            "/api/graphql",
            "/api",
            "/api/v1",
            "/api/v2",
        ]

        found = []
        for path in api_paths:
            command = [
                "curl", "-s", "-k", "-o", "/dev/null",
                "-w", "%{http_code}",
                "--connect-timeout", "3",
                f"{base}{path}",
            ]
            rc, stdout, stderr = run_command(command, timeout=8)

            if stdout.strip() in ("200", "301", "302", "401", "403"):
                code = stdout.strip()
                found.append((path, code))
                Console.success(f"API endpoint found: {path} (HTTP {code})")

        if found:
            has_graphql = any("graphql" in p.lower() for p, _ in found)
            self.session.add_finding(Finding(
                category="web",
                title=f"API Endpoints Discovered ({len(found)})",
                description=(
                    f"API documentation/endpoints on port {port}: "
                    + ", ".join(f"{p} ({c})" for p, c in found)
                ),
                severity="medium" if has_graphql else "low",
                data={
                    "endpoints": [
                        {"path": p, "status": c} for p, c in found
                    ],
                    "port": port,
                },
            ))

            # If GraphQL found, try introspection
            graphql_paths = [
                p for p, c in found
                if "graphql" in p.lower() and c == "200"
            ]
            if graphql_paths:
                self._try_graphql_introspection(base, graphql_paths[0])

    def _try_graphql_introspection(self, base_url: str, path: str):
        """Attempt GraphQL introspection query."""
        Console.info("Attempting GraphQL introspection...")
        query = '{"query":"{ __schema { types { name } } }"}'
        command = [
            "curl", "-s", "-k", "--connect-timeout", "5",
            "-X", "POST",
            "-H", "Content-Type: application/json",
            "-d", query,
            f"{base_url}{path}",
        ]
        rc, stdout, stderr = run_command(command, timeout=15)

        if rc == 0 and "__schema" in stdout:
            safe_write_file(
                self.output_dir / "graphql_introspection.json", stdout
            )
            self.session.add_finding(Finding(
                category="web",
                title="GraphQL Introspection Enabled",
                description=(
                    "GraphQL introspection is enabled - "
                    "full schema discoverable"
                ),
                severity="high",
                data={"path": path},
            ))
            Console.success("GraphQL introspection enabled!")
