"""
Base module for CTF Recon Automation

Provides the abstract ReconModule base class that all recon modules
should inherit from.
"""

import importlib
import inspect
import pkgutil
from abc import ABC, abstractmethod

from .config import Config
from .utils import ReconSession, print_module_summary


class ReconModule(ABC):
    """Abstract base class for all recon modules.

    Subclasses must set MODULE_NAME and implement run().
    Optionally set REQUIRED_TOOLS and OUTPUT_SUBDIR.
    """

    MODULE_NAME: str = ""
    REQUIRED_TOOLS: list[str] = []
    OUTPUT_SUBDIR: str = ""

    def __init__(self, config: Config, session: ReconSession, **kwargs) -> None:
        self.config = config
        self.session = session
        self.target = config.target or session.target

        if self.OUTPUT_SUBDIR:
            self.output_dir = session.output_dir / self.OUTPUT_SUBDIR
            self.output_dir.mkdir(parents=True, exist_ok=True)
        else:
            self.output_dir = session.output_dir

    @abstractmethod
    def run(self) -> ReconSession:
        """Execute the recon module and return the updated session."""
        ...

    def summarize(self) -> None:
        """Print a standard summary of this module's findings."""
        print_module_summary(f"{self.MODULE_NAME} Summary", self.session)

    def suggest_modules(self) -> list[str]:
        """Return a list of suggested follow-up module names.

        Subclasses can override this to provide context-aware suggestions
        based on discovered findings.
        """
        return []


# ---------------------------------------------------------------------------
# Plugin registry
# ---------------------------------------------------------------------------

_MODULE_REGISTRY: dict[str, type[ReconModule]] = {}


def discover_modules() -> dict[str, type[ReconModule]]:
    """Walk the ``ctf_recon`` package and register every ReconModule subclass.

    The registry is keyed by **lowercase** identifiers so that look-ups are
    case-insensitive.  For each discovered subclass the following keys are
    added:

    * ``MODULE_NAME.lower()`` -- e.g. ``"initial recon"``
    * ``OUTPUT_SUBDIR.lower()`` (when set) -- e.g. ``"nmap"``
    * A shorthand with trailing ``" recon"`` stripped -- e.g. ``"initial"``

    A ``try / except`` guard around each submodule import ensures that a
    single broken module cannot prevent the rest from being discovered.

    Returns:
        The populated ``_MODULE_REGISTRY`` dict.
    """
    import ctf_recon as _pkg

    for _importer, modname, _ispkg in pkgutil.walk_packages(
        _pkg.__path__,
        prefix=_pkg.__name__ + ".",
    ):
        try:
            module = importlib.import_module(modname)
        except Exception as exc:
            # Log the error instead of silently swallowing it.
            from .utils import get_logger
            logger = get_logger()
            if logger:
                logger.module_import_error(modname, str(exc))
            continue

        for _attr_name, obj in inspect.getmembers(module, inspect.isclass):
            if (
                issubclass(obj, ReconModule)
                and obj is not ReconModule
                and obj.MODULE_NAME
            ):
                key = obj.MODULE_NAME.lower()
                _MODULE_REGISTRY[key] = obj

                # Alias: OUTPUT_SUBDIR (e.g. "nmap")
                if obj.OUTPUT_SUBDIR:
                    _MODULE_REGISTRY[obj.OUTPUT_SUBDIR.lower()] = obj

                # Alias: strip trailing " recon" / " Recon" for shorthand
                for suffix in (" recon", " Recon"):
                    if key.endswith(suffix.lower()):
                        shorthand = key[: -len(suffix)]
                        if shorthand:
                            _MODULE_REGISTRY[shorthand] = obj

    return _MODULE_REGISTRY


def get_module_class(name: str) -> type[ReconModule] | None:
    """Look up a registered ``ReconModule`` subclass by *name*.

    On the first call the registry is lazily populated via
    :func:`discover_modules`.

    Args:
        name: A case-insensitive module name, OUTPUT_SUBDIR, or shorthand.

    Returns:
        The matching class, or ``None`` if no match is found.
    """
    if not _MODULE_REGISTRY:
        discover_modules()
    return _MODULE_REGISTRY.get(name.lower())
