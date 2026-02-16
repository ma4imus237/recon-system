#!/usr/bin/env python3
"""
AD Recon System — Active Directory Reconnaissance

Standalone entry point for AD environments (OSCP AD sets).
Supports multi-target workflows: DC + member servers.

Usage:
    python ad_system.py --dc 10.10.10.1 --domain corp.local
    python ad_system.py --dc 10.10.10.1 --domain corp.local --targets 10.10.10.2,10.10.10.3
    python ad_system.py --dc 10.10.10.1 --domain corp.local --full
    python ad_system.py --resume corp_local --module kerberoast --user john --password Pass123
"""

import argparse
import sys
from pathlib import Path

from ctf_recon.config import Config, RuntimeContext, WEB_PORTS, check_tools, _sanitize_dirname
from ctf_recon.utils import (
    Console,
    ReconSession,
    Credential,
    validate_target,
    validate_domain,
    set_logger,
    fix_ownership,
)
from ctf_recon.logger import ReconLogger
from ctf_recon.initial_recon import InitialRecon
from ctf_recon.windows_recon import WindowsRecon
from ctf_recon.web_recon import WebRecon
from ctf_recon.ad_recon import ADRecon


AD_MODULES = ["enum", "users", "asrep", "kerberoast", "bloodhound", "spray", "all"]


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments for the AD recon system."""
    parser = argparse.ArgumentParser(
        description="AD Recon System — Active Directory Reconnaissance",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    %(prog)s --dc 10.10.10.1 --domain corp.local
    %(prog)s --dc 10.10.10.1 --domain corp.local --targets 10.10.10.2,10.10.10.3
    %(prog)s --dc 10.10.10.1 --domain corp.local --full
    %(prog)s --resume corp_local --module kerberoast -u john --password Pass123
    %(prog)s --resume corp_local --module spray --password 'Password1'
        """,
    )

    # Target
    parser.add_argument("--dc", help="Domain Controller IP address (required for new session)")
    parser.add_argument("--domain", "-d", help="Domain name (e.g., corp.local)")
    parser.add_argument("--targets", help="Comma-separated member server IPs")
    parser.add_argument("--resume", help="Resume previous AD session (directory name)")

    # Credentials
    parser.add_argument("-u", "--user", help="Username for authenticated enumeration")
    parser.add_argument("--password", help="Password")
    parser.add_argument("--hash", help="NTLM hash (pass-the-hash)")

    # Module selection
    parser.add_argument(
        "-m", "--module",
        choices=AD_MODULES,
        default="all",
        help="AD module to run (default: all)",
    )

    # Options
    parser.add_argument("--full", action="store_true", help="Full AD enumeration mode")
    parser.add_argument("--batch", action="store_true", help="Non-interactive batch mode")
    parser.add_argument("-o", "--output", default="results", help="Output directory (default: results)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    parser.add_argument("--log-level", choices=["quiet", "info", "debug"], default="info", help="Log verbosity")

    return parser.parse_args()


def load_or_create_session(args: argparse.Namespace) -> tuple[Config, ReconSession, dict]:
    """Load existing session or create a new one for AD recon.

    Returns:
        Tuple of (config, session, ad_data) where ad_data holds AD-specific state.
    """
    output_dir = Path(args.output)

    if args.resume:
        session_dir = output_dir / args.resume
        session_file = session_dir / "session.json"

        if not session_file.exists():
            Console.error(f"Session file not found: {session_file}")
            sys.exit(1)

        session = ReconSession.load(session_file)
        Console.success(f"Resumed AD session for {session.target}")

        config = Config(
            target=session.target,
            runtime=RuntimeContext(
                domain=args.domain or session.domain,
                username=args.user,
                password=args.password,
                hash=args.hash,
            ),
            output_dir=output_dir,
            interactive=not args.batch,
            verbose=args.verbose,
            full_scan=args.full,
            log_level=args.log_level,
        )

        # Reconstruct ad_data from session
        ad_data = {
            "dc_ip": session.target,
            "domain": config.domain or "",
            "member_servers": [],
        }
        if args.targets:
            ad_data["member_servers"] = [t.strip() for t in args.targets.split(",") if t.strip()]

        return config, session, ad_data

    # New session
    if not args.dc:
        Console.error("Domain Controller IP is required. Use --dc or --resume")
        sys.exit(1)

    try:
        validate_target(args.dc)
    except ValueError as e:
        Console.error(str(e))
        sys.exit(1)

    if args.domain:
        try:
            validate_domain(args.domain)
        except ValueError as e:
            Console.error(str(e))
            sys.exit(1)

    # Parse member servers
    member_servers = []
    if args.targets:
        for t in args.targets.split(","):
            t = t.strip()
            if t:
                try:
                    validate_target(t)
                    member_servers.append(t)
                except ValueError as e:
                    Console.warning(f"Invalid target {t}: {e}")

    # Create session directory named after domain or DC
    dir_name = _sanitize_dirname(args.domain) if args.domain else _sanitize_dirname(args.dc)

    config = Config(
        target=args.dc,
        runtime=RuntimeContext(
            domain=args.domain,
            username=args.user,
            password=args.password,
            hash=args.hash,
        ),
        output_dir=output_dir,
        interactive=not args.batch,
        verbose=args.verbose,
        full_scan=args.full,
        log_level=args.log_level,
    )

    # Set up directory
    target_dir = output_dir / dir_name
    target_dir.mkdir(parents=True, exist_ok=True)
    config.target_dir = target_dir

    session = ReconSession(target=args.dc, output_dir=target_dir)
    if args.domain:
        session.domain = args.domain
    session.is_ad = True

    # Add CLI-provided credentials
    if args.user and (args.password or args.hash):
        session.add_credential(Credential(
            username=args.user,
            password=args.password or "",
            hash=args.hash or "",
            domain=args.domain or "",
            source="cli-provided",
            valid=False,
        ))

    ad_data = {
        "dc_ip": args.dc,
        "domain": args.domain or "",
        "member_servers": member_servers,
    }

    return config, session, ad_data


def run_phase_dc_scan(config: Config, session: ReconSession, ad_data: dict):
    """Phase 1: Scan the Domain Controller."""
    Console.header("Phase 1: Domain Controller Scanning")

    # Create DC output subdirectory
    dc_dir = session.output_dir / "dc"
    dc_dir.mkdir(exist_ok=True)
    (dc_dir / "nmap").mkdir(exist_ok=True)

    dc_session = ReconSession(target=ad_data["dc_ip"], output_dir=dc_dir)

    missing = check_tools("initial")
    if missing:
        Console.warning(f"Missing tools: {', '.join(missing)}")

    initial = InitialRecon(config, dc_session)
    initial.run()

    # Merge ports into main session
    for port in dc_session.ports:
        session.add_port(port)

    session.os_type = dc_session.os_type
    session.hostname = dc_session.hostname
    if dc_session.domain:
        session.domain = dc_session.domain
        ad_data["domain"] = dc_session.domain

    session.save()


def run_phase_domain_enum(config: Config, session: ReconSession, ad_data: dict):
    """Phase 2: Domain Enumeration (LDAP, RPC, DNS)."""
    Console.header("Phase 2: Domain Enumeration")

    if not ad_data.get("domain"):
        if config.interactive:
            domain = Console.prompt("Enter domain name (e.g., corp.local)")
            if domain:
                try:
                    validate_domain(domain)
                    ad_data["domain"] = domain
                    session.domain = domain
                    config.runtime.domain = domain
                except ValueError as e:
                    Console.error(str(e))
                    return
        else:
            Console.error("Domain not discovered and not provided. Use --domain")
            return

    ad_recon = ADRecon(config, session)
    ad_recon.run()


def run_phase_member_servers(config: Config, session: ReconSession, ad_data: dict):
    """Phase 5: Credential propagation — test found creds on member servers."""
    member_servers = ad_data.get("member_servers", [])
    if not member_servers:
        Console.info("No member servers specified. Skipping.")
        return

    Console.header("Phase 5: Member Server Enumeration")

    for target_ip in member_servers:
        Console.subheader(f"Member Server: {target_ip}")

        member_dir = session.output_dir / f"member_{_sanitize_dirname(target_ip)}"
        member_dir.mkdir(exist_ok=True)
        (member_dir / "nmap").mkdir(exist_ok=True)
        (member_dir / "windows").mkdir(exist_ok=True)

        member_session = ReconSession(target=target_ip, output_dir=member_dir)

        # Scan member
        member_config = Config(
            target=target_ip,
            runtime=config.runtime,
            output_dir=config.output_dir,
            interactive=config.interactive,
            verbose=config.verbose,
            full_scan=config.full_scan,
            log_level=config.log_level,
        )

        Console.info(f"Scanning {target_ip}...")
        InitialRecon(member_config, member_session).run()

        # Run Windows recon if ports suggest it
        if member_session.has_port(445) or member_session.has_port(135):
            Console.info(f"Running Windows enumeration on {target_ip}...")
            WindowsRecon(member_config, member_session).run()

        # Run web recon on web ports
        web_ports = [p for p in member_session.get_open_ports() if p in WEB_PORTS]
        for wp in web_ports:
            Console.info(f"Running Web recon on {target_ip}:{wp}...")
            WebRecon(member_config, member_session, port=wp).run()

        member_session.save()

        # Merge findings back to main session
        for finding in member_session.findings:
            finding.title = f"[{target_ip}] {finding.title}"
            session.add_finding(finding)
        for cred in member_session.credentials:
            session.add_credential(cred)


def run_full_ad(config: Config, session: ReconSession, ad_data: dict):
    """Run the complete AD recon workflow."""
    # Phase 1: DC Scanning
    if not session.ports:
        run_phase_dc_scan(config, session, ad_data)

    if not session.ports:
        Console.error("No open ports found on DC. Stopping.")
        return

    # Phase 2+3+4: Domain Enumeration (ADRecon handles phases 2-4)
    run_phase_domain_enum(config, session, ad_data)

    # Phase 5: Member servers
    run_phase_member_servers(config, session, ad_data)

    # Phase 6: Summary / Report
    Console.header("Phase 6: AD Recon Summary")
    session.print_summary()


def run_module(module: str, config: Config, session: ReconSession, ad_data: dict):
    """Run a specific AD module."""
    if module == "all":
        run_full_ad(config, session, ad_data)
        return

    # Ensure we have port data
    if not session.ports:
        Console.warning("No port data — scanning DC first...")
        run_phase_dc_scan(config, session, ad_data)

    # Create ADRecon instance for module-specific runs
    ad_recon = ADRecon(config, session)

    match module:
        case "enum":
            Console.header("AD Enumeration (Anonymous/Null)")
            ad_recon._ldap_anonymous()
            ad_recon._smb_domain_info()

        case "users":
            Console.header("User Enumeration")
            ad_recon._kerbrute_enum()

        case "asrep":
            Console.header("AS-REP Roasting")
            ad_recon._asrep_roast()

        case "kerberoast":
            Console.header("Kerberoasting")
            if not ad_recon._has_valid_creds():
                Console.error("Kerberoasting requires valid credentials. Use -u/--password")
                return
            cred = next(c for c in session.credentials if c.valid)
            domain = cred.domain or ad_recon.domain
            ad_recon._kerberoast(cred.username, cred.password, domain)

        case "bloodhound":
            Console.header("BloodHound Collection")
            if not ad_recon._has_valid_creds():
                Console.error("BloodHound requires valid credentials. Use -u/--password")
                return
            cred = next(c for c in session.credentials if c.valid)
            domain = cred.domain or ad_recon.domain
            ad_recon._bloodhound_collect(cred.username, cred.password, domain)

        case "spray":
            Console.header("Password Spraying")
            if not config.password:
                Console.error("Password spraying requires --password")
                return
            users_file = session.output_dir / "ad" / "valid_users.txt"
            if not users_file.exists():
                Console.error(f"No user list found at {users_file}. Run 'users' module first.")
                return
            Console.info(f"Spraying password '{config.password}' against known users...")
            from ctf_recon.utils import run_command
            command = [
                "crackmapexec", "smb", config.target,
                "-u", str(users_file), "-p", config.password,
                "-d", ad_recon.domain,
                "--continue-on-success",
            ]
            rc, stdout, stderr = run_command(command, timeout=300)
            if rc == 0:
                spray_file = session.output_dir / "ad" / "spray_results.txt"
                from ctf_recon.utils import safe_write_file
                safe_write_file(spray_file, stdout)
                Console.success(f"Spray results saved to {spray_file}")
                # Check for hits
                for line in stdout.splitlines():
                    if "+" in line or "Pwn3d!" in line:
                        Console.success(f"HIT: {line.strip()}")

    session.save()


def main():
    """Main entry point for the AD recon system."""
    Console.banner()
    print("  AD Recon System — Active Directory Reconnaissance\n")

    args = parse_args()

    logger = None
    try:
        config, session, ad_data = load_or_create_session(args)

        # Initialize logger
        log_file = session.output_dir / "recon.log"
        logger = ReconLogger(log_file, level=config.log_level)
        set_logger(logger)

        # Create AD output subdirectory
        (session.output_dir / "ad").mkdir(exist_ok=True)

        Console.info(f"DC: {ad_data['dc_ip']}")
        Console.info(f"Domain: {ad_data.get('domain', 'auto-detect')}")
        if ad_data.get("member_servers"):
            Console.info(f"Member Servers: {', '.join(ad_data['member_servers'])}")
        Console.info(f"Output: {session.output_dir}")
        mode_parts = ["Batch" if not config.interactive else "Interactive"]
        if config.full_scan:
            mode_parts.append("Full-Scan")
        Console.info(f"Mode: {' + '.join(mode_parts)}")
        Console.info(f"Log: {log_file} (level={config.log_level})")
        print()

        run_module(args.module, config, session, ad_data)

        # Final save
        session.save()
        fix_ownership(session.output_dir)
        Console.success(f"Session saved to {session.output_dir}/session.json")

    except KeyboardInterrupt:
        Console.warning("\nInterrupted by user")
        sys.exit(130)
    except Exception as e:
        Console.error(f"Error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)
    finally:
        if logger:
            logger.close()


if __name__ == "__main__":
    main()
