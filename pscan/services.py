"""Port-based service hints from the operating system's service database."""

import socket
from typing import Optional


class ServiceResolver:
    """Look up TCP service names; this does not identify the remote application."""

    def __init__(self, lookup=None):
        self._lookup = socket.getservbyport if lookup is None else lookup

    def resolve(self, port: int) -> Optional[str]:
        try:
            return self._lookup(port, "tcp") or None
        except OSError:
            # An absent entry or unavailable service database must not stop a scan.
            return None
