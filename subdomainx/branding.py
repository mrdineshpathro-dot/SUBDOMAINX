"""Shared SUBDOMAINX identity and public profile links.

Keep these values in one place so the terminal banner, CLI help and package
metadata always advertise the same project profiles.
"""

from __future__ import annotations

from typing import Final, Tuple

PROJECT_NAME: Final[str] = "SUBDOMAINX"
AUTHOR_HANDLE: Final[str] = "mrdineshpathro"

#: ``(label, URL)`` pairs shown in the terminal banner and CLI help.
PROFILE_LINKS: Final[Tuple[Tuple[str, str], ...]] = (
    ("GitHub", "https://github.com/mrdineshpathro"),
    ("Instagram", "https://www.instagram.com/mr_dineshpatro"),
    ("Buy Me a Coffee", "https://buymeacoffee.com/mrdineshpathro"),
)

__all__ = ["AUTHOR_HANDLE", "PROFILE_LINKS", "PROJECT_NAME"]
