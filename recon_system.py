#!/usr/bin/env python3
"""
Recon System — Unified CTF Reconnaissance Tool

Combines AutoRecon's broad, concurrent scanning (89 plugins) with
ctf_recon's intelligence layer (sessions, findings, credentials,
post-exploitation, reports).

Usage:
    python recon_system.py --target 10.10.10.x                    # Full workflow
    python recon_system.py --target 10.10.10.x --skip-autorecon   # Only ctf_recon scans
    python recon_system.py --resume 10_10_10_x --module post_exploit --user root --ssh-key ~/.ssh/id_rsa
    python recon_system.py --resume 10_10_10_x --module report    # Regenerate report
"""

import argparse
import os
import sys
from pathlib import Path

from ctf_recon.config import Config, RuntimeContext, WEB_PORTS, check_tools
from ctf_recon.utils import Console, ReconSession, Credential, validate_target, run_modules_parallel, set_logger, fix_ownership
from ctf_recon.logger import ReconLogger
from ctf_recon.base import get_module_class
from ctf_recon.initial_recon import InitialRecon
from ctf_recon.linux_recon import LinuxRecon
from ctf_recon.windows_recon import WindowsRecon
from ctf_recon.web_recon import WebRecon
from ctf_recon.report_gen import ReportGenerator
from ctf_recon.post_exploit import PostExploit
from ctf_recon.autorecon_adapter import AutoReconAdapter
from ctf_recon.findings_extractor import extract_all_findings
from ctf_recon.services_recon import ServicesRecon


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments for the unified recon system."""
    parser = argparse.ArgumentParser(
        description="Recon System — Unified CTF Reconnaissance (AutoRecon + ctf_recon)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    %(prog)s --target 10.10.10.x                             # Full workflow with PDF
    %(prog)s --target 10.10.10.x --skip-autorecon            # Only ctf_recon modules
    %(prog)s --target 10.10.10.x --batch --max-scans 30      # Batch with scan limit
    %(prog)s --resume 10_10_10_x --module post_exploit --user root --ssh-key ~/.ssh/id_rsa
    %(prog)s --resume 10_10_10_x --module report             # Regenerate reports
    %(prog)s --resume 10_10_10_x --module report --no-pdf    # Only HTML + Markdown
        """,
    )

    # Target
    parser.add_argument("-t", "--target", help="Target IP address or hostname")
    parser.add_argument("--resume", help="Resume previous session (target directory name)")

    # Module selection (no AD — handled by separate script)
    parser.add_argument(
        "-m", "--module",
        choices=["initial", "linux", "windows", "web", "services", "post_exploit", "report", "all"],
        default="all",
        help="Module to run (default: all). AD is handled separately.",
    )

    # AutoRecon integration
    parser.add_argument("--skip-autorecon", action="store_true", help="Skip AutoRecon, use only ctf_recon InitialRecon")
    parser.add_argument("--autorecon-timeout", type=int, default=3600, help="AutoRecon timeout in seconds (default: 3600)")
    parser.add_argument("--autorecon-args", default="", help="Extra arguments to pass to AutoRecon")
    parser.add_argument("--max-scans", type=int, default=50, help="Max concurrent scans for AutoRecon (default: 50)")

    # Report options
    parser.add_argument("--no-pdf", action="store_true", help="Skip PDF generation (only HTML + Markdown)")

    # Standard options (matching main.py)
    parser.add_argument("-p", "--port", type=int, help="Specific port for web recon")
    parser.add_argument("-d", "--domain", help="Domain name")
    parser.add_argument("-u", "--user", help="Username for authenticated enumeration")
    parser.add_argument("--password", help="Password for authenticated enumeration")
    parser.add_argument("-o", "--output", default="results", help="Output directory (default: results)")
    parser.add_argument("--batch", action="store_true", help="Non-interactive batch mode")
    parser.add_argument("--udp", action="store_true", help="Include UDP scan")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    parser.add_argument("--proxy", help="HTTP proxy (e.g., http://127.0.0.1:8080)")
    parser.add_argument("--ssh-key", help="Path to SSH private key for post-exploitation")
    parser.add_argument("--shell-type", choices=["ssh", "winrm"], default="", help="Shell type for post-exploit")
    parser.add_argument("--parallel", action="store_true", help="Run enumeration modules in parallel (experimental)")
    parser.add_argument("--full", action="store_true", help="Full scan mode: large wordlists, all optional scans, all web ports")
    parser.add_argument("--log-level", choices=["quiet", "info", "debug"], default="info", help="Log verbosity (default: info)")

    return parser.parse_args()


def load_or_create_session(args: argparse.Namespace) -> tuple[Config, ReconSession]:
    """Load existing session or create a new one."""
    output_dir = Path(args.output)

    if args.resume:
        session_dir = output_dir / args.resume
        session_file = session_dir / "session.json"

        if not session_file.exists():
            Console.error(f"Session file not found: {session_file}")
            sys.exit(1)

        session = ReconSession.load(session_file)
        Console.success(f"Resumed session for {session.target}")

        config = Config(
            target=session.target,
            runtime=RuntimeContext(
                domain=args.domain or session.domain,
                username=args.user,
                password=args.password,
                shell_type=args.shell_type,
                ssh_key=args.ssh_key,
            ),
            output_dir=output_dir,
            interactive=not args.batch,
            scan_udp=args.udp,
            verbose=args.verbose,
            full_scan=args.full,
            log_level=args.log_level,
            autorecon_timeout=args.autorecon_timeout,
            autorecon_extra_args=args.autorecon_args,
            max_scans=args.max_scans,
            generate_pdf=not args.no_pdf,
        )
        return config, session

    # New session
    if not args.target:
        Console.error("Target is required. Use --target or --resume")
        sys.exit(1)

    try:
        validate_target(args.target)
    except ValueError as e:
        Console.error(str(e))
        sys.exit(1)

    config = Config(
        target=args.target,
        runtime=RuntimeContext(
            domain=args.domain,
            username=args.user,
            password=args.password,
            shell_type=args.shell_type,
            ssh_key=args.ssh_key,
        ),
        output_dir=output_dir,
        interactive=not args.batch,
        scan_udp=args.udp,
        verbose=args.verbose,
        full_scan=args.full,
        log_level=args.log_level,
        autorecon_timeout=args.autorecon_timeout,
        autorecon_extra_args=args.autorecon_args,
        max_scans=args.max_scans,
        generate_pdf=not args.no_pdf,
    )

    target_dir = config.setup_target_directory()
    session = ReconSession(target=args.target, output_dir=target_dir)

    # Add CLI-provided credentials
    if args.user and args.password:
        session.add_credential(Credential(
            username=args.user,
            password=args.password,
            domain=args.domain or "",
            source="cli-provided",
            valid=False,
        ))

    return config, session


def _detect_web_port(session: ReconSession, args_port: int | None) -> int:
    """Determine web port from args or session data."""
    if args_port:
        return args_port
    for p in WEB_PORTS:
        if session.has_port(p):
            return p
    Console.warning("No web port detected, using default: 80")
    return 80


def _suggest_modules(session: ReconSession) -> list[str]:
    """Suggest recon modules based on discovered services (no AD)."""
    modules = []
    os_type = session.os_type

    if os_type == "linux":
        modules.append("linux")
    elif os_type == "windows":
        modules.append("windows")
    else:
        # Unknown OS — suggest both
        modules.append("linux")
        modules.append("windows")

    # Web ports
    open_ports = session.get_open_ports()
    for wp in WEB_PORTS:
        if wp in open_ports:
            modules.append("web")
            break

    # Additional services (SNMP, RMI, Docker, Elasticsearch)
    services_ports = [161, 1099, 2375, 2376, 9200, 9300]
    if any(p in open_ports for p in services_ports):
        modules.append("services")

    return modules


def run_full(config: Config, session: ReconSession, args: argparse.Namespace) -> None:
    """Run the full unified recon workflow."""

    # ---------------------------------------------------------------
    # Phase 1: SCANNING — AutoRecon or InitialRecon
    # ---------------------------------------------------------------
    Console.info("Phase 1: Scanning")

    if args.skip_autorecon:
        Console.info("AutoRecon skipped — using ctf_recon InitialRecon")
        missing = check_tools("initial")
        if missing:
            Console.warning(f"Missing tools: {', '.join(missing)}")
        initial = InitialRecon(config, session)
        initial.run()
    else:
        adapter = AutoReconAdapter(config, session)
        adapter.run()

        # If AutoRecon found no ports, fall back to InitialRecon
        if not session.ports:
            Console.warning("AutoRecon produced no port data — falling back to InitialRecon")
            initial = InitialRecon(config, session)
            initial.run()

    if not session.ports:
        Console.error("No open ports found. Stopping.")
        return

    # ---------------------------------------------------------------
    # Phase 2: PARSING — Extract findings from AutoRecon outputs
    # ---------------------------------------------------------------
    if not args.skip_autorecon:
        Console.info("Phase 2: Parsing AutoRecon outputs")
        # Find scan directory for findings extraction
        scan_dir = _find_autorecon_scans(session)
        if scan_dir:
            extract_all_findings(scan_dir, session)
        else:
            Console.warning("No AutoRecon scan directory found for findings extraction")

    # ---------------------------------------------------------------
    # Phase 3: DEEP ENUMERATION — OS-specific modules
    # ---------------------------------------------------------------
    Console.info("Phase 3: Deep Enumeration")

    suggested = _suggest_modules(session)
    Console.info(f"Suggested modules: {', '.join(suggested)}")

    if config.interactive:
        Console.question("Which modules would you like to run?")
        print("  [1] Run suggested modules")
        print("  [2] Select specific modules")
        print("  [3] Skip to report")

        choice = Console.prompt("Select option", default="1")

        if choice == "3":
            suggested = []
        elif choice == "2":
            available = ["linux", "windows", "web", "services"]
            Console.info("Available: " + ", ".join(available))
            selected = Console.prompt("Enter modules (comma-separated)").split(",")
            suggested = [m.strip() for m in selected if m.strip() in available]

    # Resolve modules to run (with interactive confirmation)
    modules_to_run: list[tuple[type, dict]] = []
    for module in suggested:
        cls = get_module_class(module)
        if cls is None:
            # Fallback for unknown modules
            _run_deep_module(module, config, session, args)
            continue

        # In full-scan mode, run web recon on every web port
        if module == "web" and config.full_scan:
            web_ports = [p for p in session.get_open_ports() if p in WEB_PORTS]
            if not web_ports:
                web_ports = [80]
            for wp in web_ports:
                modules_to_run.append((cls, {"port": wp}))
            continue

        kwargs: dict = {}
        if module == "web":
            kwargs["port"] = _detect_web_port(session, args.port)

        if config.interactive and not config.full_scan:
            label = cls.MODULE_NAME or module
            if not Console.confirm(f"Run {label}?"):
                continue

        modules_to_run.append((cls, kwargs))

    # Run modules — parallel or sequential
    if getattr(args, "parallel", False) and len(modules_to_run) > 1:
        Console.info(f"Running {len(modules_to_run)} modules in parallel...")
        run_modules_parallel(modules_to_run, config, session)
    else:
        for cls, kwargs in modules_to_run:
            missing = check_tools(cls.MODULE_NAME.lower().replace(" recon", "").replace(" ", "_"))
            if missing:
                Console.warning(f"Missing tools for {cls.MODULE_NAME}: {', '.join(missing)}")
            Console.info(f"Running {cls.MODULE_NAME}...")
            cls(config, session, **kwargs).run()

    # ---------------------------------------------------------------
    # Phase 4: POST-EXPLOITATION — if credentials available
    # ---------------------------------------------------------------
    valid_creds = [c for c in session.credentials if c.valid]
    if valid_creds:
        Console.info("Phase 4: Post-Exploitation")
        Console.info(f"Found {len(valid_creds)} valid credential(s)")

        run_post = not config.interactive or Console.confirm("Run post-exploitation?")
        if run_post:
            post = PostExploit(config, session)
            post.run()
    else:
        Console.info("Phase 4: Post-Exploitation (skipped — no valid credentials)")

    # ---------------------------------------------------------------
    # Phase 5: REPORTING — Markdown + HTML + PDF
    # ---------------------------------------------------------------
    Console.info("Phase 5: Report Generation")
    report = ReportGenerator(config, session)
    report.run()

    # Final summary
    session.print_summary()


def _find_autorecon_scans(session: ReconSession) -> Path | None:
    """Find the AutoRecon scans directory."""
    autorecon_dir = session.output_dir / "autorecon"
    if not autorecon_dir.is_dir():
        return None

    # Look for scans/ directory
    for p in autorecon_dir.rglob("scans"):
        if p.is_dir():
            return p
    return None


def _run_deep_module(module: str, config: Config, session: ReconSession, args: argparse.Namespace) -> None:
    """Run a single deep enumeration module with duplicate avoidance."""
    missing = check_tools(module)
    if missing:
        Console.warning(f"Missing tools for {module}: {', '.join(missing)}")

    match module:
        case "linux":
            if session.os_type in ("linux", "unknown") or not config.interactive:
                Console.info("Running Linux enumeration...")
                LinuxRecon(config, session).run()
            elif config.interactive and Console.confirm("Run Linux enumeration?"):
                LinuxRecon(config, session).run()

        case "windows":
            if session.os_type in ("windows", "unknown") or not config.interactive:
                Console.info("Running Windows enumeration...")
                WindowsRecon(config, session).run()
            elif config.interactive and Console.confirm("Run Windows enumeration?"):
                WindowsRecon(config, session).run()

        case "web":
            if not config.interactive:
                port = _detect_web_port(session, args.port)
                Console.info(f"Running Web recon on port {port}...")
                WebRecon(config, session, port=port).run()
            elif Console.confirm("Run Web Application recon?"):
                port = _detect_web_port(session, args.port)
                WebRecon(config, session, port=port).run()

        case "services":
            if not config.interactive:
                Console.info("Running Services enumeration...")
                ServicesRecon(config, session).run()
            elif Console.confirm("Run Services recon (SNMP, RMI, Docker, etc.)?"):
                ServicesRecon(config, session).run()


def run_module(module: str, config: Config, session: ReconSession, args: argparse.Namespace) -> None:
    """Run a specific module or the full workflow."""
    if module == "all":
        run_full(config, session, args)
        return

    missing = check_tools(module)
    if missing:
        Console.warning(f"Missing tools for {module}: {', '.join(missing)}")

    match module:
        case "initial":
            if args.skip_autorecon:
                InitialRecon(config, session).run()
            else:
                adapter = AutoReconAdapter(config, session)
                adapter.run()
                if not session.ports:
                    Console.warning("Falling back to InitialRecon")
                    InitialRecon(config, session).run()

        case "linux":
            if not session.ports:
                Console.warning("No port data — running initial scan first...")
                InitialRecon(config, session).run()
            LinuxRecon(config, session).run()

        case "windows":
            if not session.ports:
                Console.warning("No port data — running initial scan first...")
                InitialRecon(config, session).run()
            WindowsRecon(config, session).run()

        case "web":
            if not session.ports:
                Console.warning("No port data — running initial scan first...")
                InitialRecon(config, session).run()
            if config.full_scan:
                web_ports = [p for p in session.get_open_ports() if p in WEB_PORTS]
                if not web_ports:
                    web_ports = [80]
                for wp in web_ports:
                    Console.info(f"Running Web recon on port {wp}...")
                    WebRecon(config, session, port=wp).run()
            else:
                port = _detect_web_port(session, args.port)
                WebRecon(config, session, port=port).run()

        case "services":
            if not session.ports:
                Console.warning("No port data — running initial scan first...")
                InitialRecon(config, session).run()
            ServicesRecon(config, session).run()

        case "post_exploit":
            PostExploit(config, session).run()

        case "report":
            ReportGenerator(config, session).run()


def main():
    """Main entry point for the unified recon system."""
    Console.banner()
    print("  Unified Recon System — AutoRecon + ctf_recon\n")

    args = parse_args()

    # Set proxy env vars
    if args.proxy:
        os.environ["HTTP_PROXY"] = args.proxy
        os.environ["HTTPS_PROXY"] = args.proxy

    logger = None
    try:
        config, session = load_or_create_session(args)

        # Initialize logger
        log_file = session.output_dir / "recon.log"
        logger = ReconLogger(log_file, level=config.log_level)
        set_logger(logger)

        Console.info(f"Target: {config.target}")
        Console.info(f"Output: {session.output_dir}")
        mode_parts = ["Batch" if not config.interactive else "Interactive"]
        if config.full_scan:
            mode_parts.append("Full-Scan")
        Console.info(f"Mode: {' + '.join(mode_parts)}")
        Console.info(f"Log: {log_file} (level={config.log_level})")
        if not args.skip_autorecon and args.module in ("all", "initial"):
            Console.info(f"AutoRecon: enabled (timeout={config.autorecon_timeout}s, max_scans={config.max_scans})")
        print()

        run_module(args.module, config, session, args)

        # Final save
        session.save()

        # Fix ownership if any sudo commands were run (nmap SYN/UDP)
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
