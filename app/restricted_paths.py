"""Retain the private source exclusion without shipping its label."""

from hashlib import sha256


_MARKER_LENGTH = 27
_MARKER_SHA256 = bytes.fromhex('a69b20bed11c2da696885332c123f2586dc30ccbe8b4d54e47863b5afcb107d8')


def matches_restricted_marker(component):
    """Check the approved case-insensitive substring policy."""
    normalized = component.lower()
    for offset in range(len(normalized) - _MARKER_LENGTH + 1):
        part = normalized[offset:offset + _MARKER_LENGTH]
        if sha256(part.encode('utf-8', errors='surrogatepass')).digest() == _MARKER_SHA256:
            return True
    return False
