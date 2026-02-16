"""
CTF Recon Automation Package

Semi-automated reconnaissance toolkit for CTF environments.
Designed for Kali Linux 2025.
"""

__version__ = "1.0.0"
__author__ = "CTF Automation"

from .config import Config, RuntimeContext, WORDLISTS, WEB_PORTS, TIMEOUTS
from .utils import Console, ReconSession, validate_target, validate_domain, safe_write_file, banner_grab, TIMEOUT_RC, run_modules_parallel, set_logger, get_logger, fix_ownership
from .logger import ReconLogger
from .base import ReconModule, discover_modules, get_module_class
from .initial_recon import InitialRecon
from .linux_recon import LinuxRecon
from .windows_recon import WindowsRecon
from .web_recon import WebRecon
from .ad_recon import ADRecon
from .report_gen import ReportGenerator
from .post_exploit import PostExploit
from .autorecon_adapter import AutoReconAdapter
from .findings_extractor import extract_all_findings
from .services_recon import ServicesRecon

__all__ = [
    "Config",
    "RuntimeContext",
    "WORDLISTS",
    "WEB_PORTS",
    "TIMEOUTS",
    "Console",
    "ReconSession",
    "validate_target",
    "validate_domain",
    "safe_write_file",
    "banner_grab",
    "TIMEOUT_RC",
    "run_modules_parallel",
    "set_logger",
    "get_logger",
    "fix_ownership",
    "ReconLogger",
    "ReconModule",
    "discover_modules",
    "get_module_class",
    "InitialRecon",
    "LinuxRecon",
    "WindowsRecon",
    "WebRecon",
    "ADRecon",
    "ReportGenerator",
    "PostExploit",
    "AutoReconAdapter",
    "extract_all_findings",
    "ServicesRecon",
]
