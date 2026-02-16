#!/usr/bin/env python3
"""
CTF Recon Automation - Main Entry Point

Semi-automated reconnaissance toolkit for CTF environments.
Designed for Kali Linux 2025.

Usage:
    python main.py --target 10.10.10.x
    python main.py --target 10.10.10.x --module initial
    python main.py --target 10.10.10.x --module web --port 8080
    python main.py --target 10.10.10.x --module ad --domain domain.local
"""

import argparse
import os
import sys
from pathlib import Path

from ctf_recon.config import Config, RuntimeContext, WEB_PORTS, check_tools
from ctf_recon.utils import Console, ReconSession, validate_target, run_modules_parallel, set_logger, fix_ownership
from ctf_recon.logger import ReconLogger
from ctf_recon.base import get_module_class
from ctf_recon.initial_recon import InitialRecon
from ctf_recon.linux_recon import LinuxRecon
from ctf_recon.windows_recon import WindowsRecon
from ctf_recon.web_recon import WebRecon
from ctf_recon.ad_recon import ADRecon
from ctf_recon.report_gen import ReportGenerator
from ctf_recon.post_exploit import PostExploit
from ctf_recon.services_recon import ServicesRecon


def parse_args() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="CTF Recon Automation - Semi-automated reconnaissance toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    %(prog)s --target 10.10.10.x                    # Full interactive recon
    %(prog)s --target 10.10.10.x --module initial   # Port scanning only
    %(prog)s --target 10.10.10.x --module linux     # Linux enumeration
    %(prog)s --target 10.10.10.x --module windows   # Windows enumeration
    %(prog)s --target 10.10.10.x --module web       # Web application recon
    %(prog)s --target 10.10.10.x --module ad        # Active Directory recon
    %(prog)s --target 10.10.10.x --batch            # Non-interactive mode
    %(prog)s --resume 10_10_10_x                    # Resume previous session
    %(prog)s --resume 10_10_10_x --module report    # Generate HTML report
    %(prog)s --resume 10_10_10_x --module post_exploit --user root --ssh-key ~/.ssh/id_rsa
        """
    )

    parser.add_argument(
        "-t", "--target",
        help="Target IP address or hostname",
        required=False,
    )

    parser.add_argument(
        "-m", "--module",
        choices=["initial", "linux", "windows", "web", "ad", "services", "post_exploit", "report", "all"],
        default="all",
        help="Recon module to run (default: all)",
    )

    parser.add_argument(
        "-p", "--port",
        type=int,
        help="Specific port for web recon (default: auto-detect)",
    )

    parser.add_argument(
        "-d", "--domain",
        help="Domain name for AD recon",
    )

    parser.add_argument(
        "-u", "--user",
        help="Username for authenticated enumeration",
    )

    parser.add_argument(
        "--password",
        help="Password for authenticated enumeration",
    )

    parser.add_argument(
        "-o", "--output",
        default="results",
        help="Output directory (default: results)",
    )

    parser.add_argument(
        "--batch",
        action="store_true",
        help="Non-interactive batch mode",
    )

    parser.add_argument(
        "--resume",
        help="Resume previous session (provide target directory name)",
    )

    parser.add_argument(
        "--udp",
        action="store_true",
        help="Include UDP scan in initial recon",
    )

    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Verbose output",
    )

    parser.add_argument(
        "--proxy",
        help="HTTP proxy for tools (e.g., http://127.0.0.1:8080 for Burp)",
    )

    parser.add_argument(
        "--report",
        action="store_true",
        help="Generate HTML report after recon",
    )

    parser.add_argument(
        "--ssh-key",
        help="Path to SSH private key for post-exploitation",
    )

    parser.add_argument(
        "--shell-type",
        choices=["ssh", "winrm"],
        default="",
        help="Shell type for post-exploitation (default: auto-detect)",
    )

    parser.add_argument(
        "--parallel",
        action="store_true",
        help="Run enumeration modules in parallel (experimental)",
    )

    parser.add_argument(
        "--full",
        action="store_true",
        help="Full scan mode: large wordlists, all optional scans, all web ports",
    )

    parser.add_argument(
        "--log-level",
        choices=["quiet", "info", "debug"],
        default="info",
        help="Log verbosity (default: info)",
    )

    return parser.parse_args()


def load_or_create_session(args: argparse.Namespace) -> tuple[Config, ReconSession]:
    """Load existing session or create new one."""
    output_dir = Path(args.output)

    if args.resume:
        # Load existing session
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
        )

        return config, session

    # Create new session
    if not args.target:
        Console.error("Target is required. Use --target or --resume")
        sys.exit(1)

    # Validate target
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
    )

    target_dir = config.setup_target_directory()

    session = ReconSession(
        target=args.target,
        output_dir=target_dir,
    )

    # Add credentials if provided
    if args.user and args.password:
        from ctf_recon.utils import Credential
        session.add_credential(Credential(
            username=args.user,
            password=args.password,
            domain=args.domain or "",
            source="cli-provided",
            valid=False,  # Not yet verified
        ))

    return config, session


def _ensure_ports(config: Config, session: ReconSession):
    """Run initial recon if no port data exists."""
    if not session.ports:
        Console.warning("No port data. Running initial recon first...")
        initial = InitialRecon(config, session)
        initial.run()


def _detect_web_port(session: ReconSession, args_port: int | None) -> int:
    """Determine web port from args or session ports."""
    if args_port:
        return args_port
    for p in WEB_PORTS:
        if session.has_port(p):
            return p
    Console.warning("No web port detected, using default: 80")
    return 80


def run_module(module: str, config: Config, session: ReconSession, args: argparse.Namespace):
    """Run a specific recon module."""
    if module == "all":
        run_full_recon(config, session, args)
        return

    # Tool preflight check
    missing = check_tools(module)
    if missing:
        Console.warning(f"Missing tools for {module}: {', '.join(missing)}")
        Console.warning("Some checks may fail.")

    match module:
        case "initial":
            recon = InitialRecon(config, session)
            recon.run()

        case "linux":
            _ensure_ports(config, session)
            recon = LinuxRecon(config, session)
            recon.run()

        case "windows":
            _ensure_ports(config, session)
            recon = WindowsRecon(config, session)
            recon.run()

        case "web":
            _ensure_ports(config, session)
            if config.full_scan:
                web_ports = [p for p in session.get_open_ports() if p in WEB_PORTS]
                if not web_ports:
                    web_ports = [80]
                for wp in web_ports:
                    Console.info(f"Running Web recon on port {wp}...")
                    WebRecon(config, session, port=wp).run()
            else:
                port = _detect_web_port(session, args.port)
                recon = WebRecon(config, session, port=port)
                recon.run()

        case "ad":
            _ensure_ports(config, session)
            recon = ADRecon(config, session)
            recon.run()

        case "services":
            _ensure_ports(config, session)
            recon = ServicesRecon(config, session)
            recon.run()

        case "post_exploit":
            post = PostExploit(config, session)
            post.run()

        case "report":
            report = ReportGenerator(config, session)
            report.run()


def run_full_recon(config: Config, session: ReconSession, args: argparse.Namespace):
    """Run full reconnaissance workflow."""
    # Phase 1: Initial Recon
    Console.info("Starting Phase 1: Initial Reconnaissance")
    initial = InitialRecon(config, session)
    initial.run()

    if not session.ports:
        Console.error("No open ports found. Stopping recon.")
        return

    # Phase 2: OS-specific enumeration
    Console.info("Starting Phase 2: OS-Specific Enumeration")

    suggested_modules = initial.suggest_modules()
    Console.info(f"Suggested modules: {', '.join(suggested_modules)}")

    if config.interactive:
        # Ask user which modules to run
        Console.question("Which modules would you like to run?")
        print("  [1] Run suggested modules")
        print("  [2] Select specific modules")
        print("  [3] Skip to summary")

        choice = Console.prompt("Select option", default="1")

        if choice == "3":
            session.print_summary()
            return

        if choice == "2":
            # Manual selection
            available = ["linux", "windows", "web", "ad", "services"]
            Console.info("Available modules: " + ", ".join(available))
            selected = Console.prompt("Enter modules (comma-separated)").split(",")
            suggested_modules = [m.strip() for m in selected if m.strip() in available]

    # Resolve modules to run (with interactive confirmation)
    modules_to_run: list[tuple[type, dict]] = []
    for module in suggested_modules:
        cls = get_module_class(module)
        if cls is None:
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
            Console.info(f"Running {cls.MODULE_NAME}...")
            cls(config, session, **kwargs).run()

    # Final summary
    session.print_summary()

    # Generate report if requested
    if args.report:
        Console.info("Generating HTML report...")
        report = ReportGenerator(config, session)
        report.run()


def main():
    """Main entry point."""
    Console.banner()

    args = parse_args()

    # Set proxy env vars if requested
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
        print()

        run_module(args.module, config, session, args)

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
