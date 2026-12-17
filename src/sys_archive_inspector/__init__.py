"""Archive safety inspector."""

from .core import inspect_archive, inspect_tar, inspect_zip

__version__ = "0.1.0"
__all__ = ["inspect_archive", "inspect_tar", "inspect_zip"]
