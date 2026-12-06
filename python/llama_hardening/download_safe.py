"""Safe download helpers (audit: conversion/download H3, H4, M4, M5, M7).

Upstream problems fixed here:

* H3 - downloaded blobs were never hash-verified (common/download.cpp,
  hf-cache.cpp). download_file_verified() streams the body through
  SHA-256 and compares it to the expected HF oid or OCI digest
  (sha256:<64 hex>) before the file is trusted; on mismatch the partial
  file is deleted and ValueError is raised.
* H4 - common_remote_get_content was unbounded (download.cpp:942,1006).
  download_bytes_bounded() caps the response (default 1 MiB for tokens,
  16 MiB for manifests) and applies a 30 s timeout.
* M4 - a stale cached file was trusted when HEAD failed or no ETag was
  present (download.cpp:385-400). This helper never trusts a cache entry
  without a hash: callers must pass expected_sha256 and re-verify with
  sha256_file() before use.
* M5 - convert_hf_to_gguf_update.py downloaded unbounded, with no
  timeout and no hash. Same fix as H3/H4: stream, timeout 30 s,
  SHA-256 vs the checksum from the source.
* M7 - no SSRF / private-IP controls on model URLs. is_allowed_url()
  implements the opt-in policy: HTTPS only by default, an optional
  allowlist of hosts, and a private/reserved-IP block (loopback, RFC1918,
  link-local, metadata 169.254.0.0/16). http:// is rejected unless
  explicitly allowed.

Only the standard library is used (urllib). No credentials are read,
stored, or sent by this module.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_TIMEOUT_S = 30
MAX_TOKEN_SIZE = 1 * 1024 * 1024        # 1 MiB  (H4: token responses)
MAX_MANIFEST_SIZE = 16 * 1024 * 1024    # 16 MiB (H4: manifest responses)
MAX_BLOB_SIZE = 64 * 1024 * 1024 * 1024  # 64 GiB sanity cap for model blobs

_CHUNK = 1024 * 1024  # 1 MiB streaming chunks
_DIGEST_RE = re.compile(r"^sha256:([0-9a-f]{64})$")


def sha256_hex(data: bytes) -> str:
    """SHA-256 hex digest of data."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Streaming SHA-256 hex digest of a file (never loads it whole)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def normalise_digest(expected: str) -> str:
    """Accept sha256:<hex> or bare <hex>; return lowercase bare hex.

    Raises ValueError on anything else - a malformed expected digest
    must never silently pass verification.
    """
    expected = expected.strip().lower()
    m = _DIGEST_RE.match(expected)
    if m:
        return m.group(1)
    if re.fullmatch(r"[0-9a-f]{64}", expected):
        return expected
    raise ValueError(f"invalid expected SHA-256 digest: {expected!r}")


def verify_digest(data: bytes, expected: str) -> bool:
    """True iff sha256(data) equals the expected digest (constant-time)."""
    want = normalise_digest(expected)
    got = sha256_hex(data)
    return hmac.compare_digest(got, want)


def verify_file_digest(path: str | Path, expected: str) -> bool:
    """True iff the file's streaming SHA-256 equals the expected digest."""
    return hmac.compare_digest(sha256_file(path), normalise_digest(expected))


def _host_is_private_ip(host: str) -> bool:
    """True if host resolves to (or literally is) a non-public IP.

    Blocked explicitly (not via ip.is_private, which also flags the
    198.18.0.0/15 benchmarking range that sandboxed resolvers use as a
    stand-in for public addresses): loopback, RFC1918, link-local
    (incl. cloud metadata 169.254.169.254), CGNAT 100.64/10,
    unspecified, multicast and reserved addresses. DNS resolution
    failure is treated as *not* private here; the caller still needs
    the allowlist check, and a failed resolve fails the download
    anyway. Note: resolve-then-check has a TOCTOU gap (DNS rebinding);
    production use should pin the resolved IP.
    """
    blocked = (
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("100.64.0.0/10"),
        ipaddress.ip_network("0.0.0.0/8"),
        ipaddress.ip_network("224.0.0.0/4"),
        ipaddress.ip_network("240.0.0.0/4"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("fc00::/7"),
        ipaddress.ip_network("fe80::/10"),
    )

    def _blocked(ip_str: str) -> bool:
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        return any(ip in net for net in blocked)

    try:
        ipaddress.ip_address(host)
        return _blocked(host)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return False
    return any(_blocked(info[4][0]) for info in infos)


def is_allowed_url(
    url: str,
    *,
    allow_http: bool = False,
    allowed_hosts: frozenset[str] | set[str] | None = None,
    block_private_ips: bool = True,
) -> bool:
    """SSRF policy check for a model URL (audit M7).

    Default policy: https only, no private/reserved destination IPs.
    If allowed_hosts is given, the host must be in it (opt-in allowlist).
    http is rejected unless allow_http=True (local registries only).
    """
    try:
        parts = urllib.parse.urlparse(url)
    except ValueError:
        return False
    if parts.scheme == "http" and not allow_http:
        return False
    if parts.scheme != "https" and not (parts.scheme == "http" and allow_http):
        return False
    host = (parts.hostname or "").lower()
    if not host:
        return False
    if allowed_hosts is not None and host not in {h.lower() for h in allowed_hosts}:
        return False
    if block_private_ips and _host_is_private_ip(host):
        return False
    return True


def download_bytes_bounded(
    url: str,
    *,
    max_size: int = MAX_MANIFEST_SIZE,
    timeout: float = DEFAULT_TIMEOUT_S,
    allowed_hosts: frozenset[str] | set[str] | None = None,
) -> bytes:
    """GET url with a size cap and a timeout; return the body.

    Raises ValueError if the URL fails the SSRF policy, if Content-Length
    already exceeds max_size, or if the body exceeds max_size mid-stream.
    Raises TimeoutError / URLError on network failure. The body is never
    held unbounded: bytes are accumulated only up to max_size.
    """
    if max_size <= 0:
        raise ValueError("max_size must be positive")
    if not is_allowed_url(url, allowed_hosts=allowed_hosts):
        raise ValueError(f"URL rejected by download policy: {url!r}")
    req = urllib.request.Request(url, headers={"User-Agent": "llama-hardened/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            length = resp.headers.get("Content-Length")
            if length is not None:
                try:
                    if int(length) > max_size:
                        raise ValueError(
                            f"Content-Length {length} exceeds cap {max_size}"
                        )
                except ValueError as e:
                    if "exceeds cap" in str(e):
                        raise
                    raise ValueError(f"invalid Content-Length: {length!r}") from e
            body = bytearray()
            while True:
                chunk = resp.read(_CHUNK)
                if not chunk:
                    break
                body += chunk
                if len(body) > max_size:
                    raise ValueError(
                        f"response body exceeds cap {max_size} bytes"
                    )
            return bytes(body)
    except urllib.error.URLError as e:
        if isinstance(e.reason, socket.timeout) or "timed out" in str(e.reason):
            raise TimeoutError(f"download timed out after {timeout}s: {url}") from e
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
    """Download url to dest, streaming SHA-256, verifying before trusting.

    The file is written to ``dest + ".partial"`` first and only renamed
    into place after the hash matches. On hash mismatch (or any failure)
    the partial file is removed and ValueError is raised. A pre-existing
    dest file is never trusted without re-verification: if it exists and
    its hash matches, it is kept and returned; otherwise it is replaced.

    The partial file is created with O_EXCL-style semantics via
    Path.open("xb") after removing a stale partial, so a symlinked
    ``.partial`` path cannot redirect the write (audit M2).
    """
    want = normalise_digest(expected_sha256)
    dest = Path(dest)
    if dest.is_symlink():
        raise ValueError(f"destination must not be a symlink: {dest}")
    if dest.exists() and verify_file_digest(dest, want):
        return dest
    if not is_allowed_url(url, allowed_hosts=allowed_hosts):
        raise ValueError(f"URL rejected by download policy: {url!r}")

    dest.parent.mkdir(parents=True, exist_ok=True)
    partial = dest.with_name(dest.name + ".partial")
    if partial.is_symlink() or partial.exists():
        partial.unlink()
    h = hashlib.sha256()
    total = 0
    req = urllib.request.Request(url, headers={"User-Agent": "llama-hardened/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp, open(
            partial, "xb"
        ) as f:
            length = resp.headers.get("Content-Length")
            if length is not None and int(length) > max_size:
                raise ValueError(f"Content-Length {length} exceeds cap {max_size}")
            while True:
                chunk = resp.read(_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_size:
                    raise ValueError(f"download exceeds cap {max_size} bytes")
                h.update(chunk)
                f.write(chunk)
    except BaseException:
        try:
            partial.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    if not hmac.compare_digest(h.hexdigest(), want):
        partial.unlink(missing_ok=True)
        raise ValueError(
            f"SHA-256 mismatch for {url}: expected {want}, "
            f"got {h.hexdigest()} - file discarded, not trusted"
        )
    partial.replace(dest)
    return dest
