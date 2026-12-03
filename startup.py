"""Startup checks shared by the entry points; keep this module usable on older Python."""
import sys


def wait_for_exit() -> None:
    try:
        input("Press Enter to exit...")
    except (EOFError, KeyboardInterrupt):
        pass


def require_supported_python(*, prompt: bool = False) -> None:
    if sys.version_info < (3, 14):
        print(f"ERROR: umadump requires Python 3.14 or newer (running {sys.version.split()[0]}).")

        if prompt:
            wait_for_exit()

        raise SystemExit(1)
