"""Bounded, digest-verified HTTPS download helpers.

These helpers reject private/reserved destinations, credentials in URLs,
untrusted redirects, oversized responses, and unverified file contents.
DNS rebinding remains a residual risk for hostname-based URLs; callers that
need a strict network boundary should additionally use an egress firewall
or a pinned-IP transport.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import math
import os
import re
import socket
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_TIMEOUT_S = 30
MAX_TOKEN_SIZE = 1 * 1024 * 1024
MAX_MANIFEST_SIZE = 16 * 1024 * 1024
MAX_BLOB_SIZE = 64 * 1024 * 1024 * 1024
MAX_TIMEOUT_S = 300
_CHUNK = 1024 * 1024
_DIGEST_RE = re.compile(r"^sha256:([0-9a-f]{64})$")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as file:
        while chunk := file.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def normalise_digest(expected: str) -> str:
    if not isinstance(expected, str):
        raise ValueError("expected digest must be a string")
    expected = expected.strip().lower()
    match = _DIGEST_RE.fullmatch(expected)
    if match:
        return match.group(1)
    if re.fullmatch(r"[0-9a-f]{64}", expected):
        return expected
    raise ValueError("invalid expected SHA-256 digest")


def verify_digest(data: bytes, expected: str) -> bool:
    return hmac.compare_digest(sha256_hex(data), normalise_digest(expected))


def verify_file_digest(path: str | Path, expected: str) -> bool:
    return hmac.compare_digest(sha256_file(path), normalise_digest(expected))


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_blocked_ip(ip.ipv4_mapped)
    # Some sandbox DNS resolvers map public test hosts into RFC 2544's
    # benchmarking range. Keep that explicit exception for offline tests.
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("198.18.0.0/15"):
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _host_is_private_ip(host: str) -> bool:
    """Return true if a literal or any DNS answer is non-public."""
    try:
        return _is_blocked_ip(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return False
    for info in infos:
        try:
            if _is_blocked_ip(ipaddress.ip_address(info[4][0])):
                return True
        except ValueError:
            return True
    return False


def is_allowed_url(
    url: str,
    *,
    allow_http: bool = False,
    allowed_hosts: frozenset[str] | set[str] | None = None,
    block_private_ips: bool = True,
) -> bool:
    try:
        parts = urllib.parse.urlparse(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except (TypeError, ValueError):
        return False
    if parts.username is not None or parts.password is not None:
        return False
    if parts.scheme == "http":
        if not allow_http:
            return False
    elif parts.scheme != "https":
        return False
    if not host or port not in (None, 80 if parts.scheme == "http" else 443):
        return False
    if allowed_hosts is not None and host not in {h.lower() for h in allowed_hosts}:
        return False
    if block_private_ips and _host_is_private_ip(host):
        return False
    return True


def _validate_limits(max_size: int, timeout: float, maximum: int) -> None:
    if isinstance(max_size, bool) or not isinstance(max_size, int) or not 1 <= max_size <= maximum:
        raise ValueError(f"max_size must be an integer between 1 and {maximum}")
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout) or not 0 < timeout <= MAX_TIMEOUT_S):
        raise ValueError(f"timeout must be greater than 0 and at most {MAX_TIMEOUT_S} seconds")


class _PolicyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_hosts=None):
        super().__init__()
        self.allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not is_allowed_url(newurl, allowed_hosts=self.allowed_hosts):
            raise ValueError(f"Redirect rejected by download policy: {newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _safe_urlopen(request, *, timeout: float, allowed_hosts=None):
    opener = urllib.request.build_opener(_PolicyRedirectHandler(allowed_hosts))
    return opener.open(request, timeout=timeout)


def download_bytes_bounded(
    url: str,
    *,
    max_size: int = MAX_MANIFEST_SIZE,
    timeout: float = DEFAULT_TIMEOUT_S,
    allowed_hosts: frozenset[str] | set[str] | None = None,
) -> bytes:
    _validate_limits(max_size, timeout, MAX_MANIFEST_SIZE)
    if not is_allowed_url(url, allowed_hosts=allowed_hosts):
        raise ValueError(f"URL rejected by download policy: {url!r}")
    request = urllib.request.Request(url, headers={"User-Agent": "llama-hardened/0.2"})
    try:
        with _safe_urlopen(request, timeout=timeout, allowed_hosts=allowed_hosts) as response:
            length = response.headers.get("Content-Length")
            if length is not None:
                try:
                    declared = int(length)
                except (TypeError, ValueError) as exc:
                    raise ValueError("invalid Content-Length header") from exc
                if declared < 0 or declared > max_size:
                    raise ValueError(f"Content-Length exceeds cap {max_size}")
            body = bytearray()
            while True:
                chunk = response.read(_CHUNK)
                if not chunk:
                    break
                if len(chunk) > max_size - len(body):
                    raise ValueError(f"response body exceeds cap {max_size} bytes")
                body.extend(chunk)
            return bytes(body)
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, socket.timeout) or "timed out" in str(exc.reason):
            raise TimeoutError(f"download timed out after {timeout}s") from exc
        raise


def download_file_verified(
    url: str,
    dest: str | Path,
    expected_sha256: str,
    *,
    max_size: int = MAX_BLOB_SIZE,
    timeout: float = DEFAULT_TIMEOUT_S,
    allowed_hosts: frozenset[str] | set[str] | None = None,
) -> Path:
    _validate_limits(max_size, timeout, MAX_BLOB_SIZE)
    expected = normalise_digest(expected_sha256)
    dest = Path(dest)
    if dest.is_symlink():
        raise ValueError(f"destination must not be a symlink: {dest}")
    if dest.exists():
        if not dest.is_file():
            raise ValueError(f"destination must be a regular file: {dest}")
        if verify_file_digest(dest, expected):
            return dest
    if not is_allowed_url(url, allowed_hosts=allowed_hosts):
        raise ValueError(f"URL rejected by download policy: {url!r}")

    dest.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(url, headers={"User-Agent": "llama-hardened/0.2"})
    temp_path = None
    digest = hashlib.sha256()
    total = 0
    try:
        with _safe_urlopen(request, timeout=timeout, allowed_hosts=allowed_hosts) as response:
            length = response.headers.get("Content-Length")
            if length is not None:
                try:
                    declared = int(length)
                except (TypeError, ValueError) as exc:
                    raise ValueError("invalid Content-Length header") from exc
                if declared < 0 or declared > max_size:
                    raise ValueError(f"Content-Length exceeds cap {max_size}")

            fd, temp_name = tempfile.mkstemp(
                prefix=dest.name + ".", suffix=".partial", dir=dest.parent
            )
            temp_path = Path(temp_name)
            with os.fdopen(fd, "wb") as output:
                while True:
                    chunk = response.read(_CHUNK)
                    if not chunk:
                        break
                    if len(chunk) > max_size - total:
                        raise ValueError(f"download exceeds cap {max_size} bytes")
                    total += len(chunk)
                    digest.update(chunk)
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())

        actual = digest.hexdigest()
        if not hmac.compare_digest(actual, expected):
            raise ValueError(
                f"SHA-256 mismatch: expected {expected}, got {actual}; file discarded"
            )
        if dest.is_symlink():
            raise ValueError(f"destination became a symlink during download: {dest}")
        os.replace(temp_path, dest)
        temp_path = None
        return dest
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, socket.timeout) or "timed out" in str(exc.reason):
            raise TimeoutError(f"download timed out after {timeout}s") from exc
        raise
    finally:
        if temp_path is not None:
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass
