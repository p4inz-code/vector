"""Single version authority for the Vector OSINT Python engine."""
import os

_ROOT_VERSION_FILE = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "VERSION")
)


def _read_version() -> str:
    try:
        with open(_ROOT_VERSION_FILE, "r", encoding="utf-8") as fh:
            val = fh.read().strip()
            if val:
                return val
    except OSError:
        pass
    return "2.0.0"


__version__ = _read_version()
USER_AGENT = f"Vector-OSINT/{__version__}"
