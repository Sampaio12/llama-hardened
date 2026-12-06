"""llama_hardening — defensive helpers for working with llama.cpp inputs.

Stdlib only. Nothing here executes model code, loads a model, or talks
to a server. It validates untrusted inputs (model directories, weight
maps, downloaded blobs) *before* they reach llama.cpp / the conversion
scripts, so a malicious model directory cannot turn a conversion or a
download into code execution, a path traversal, or a silent bad file.

Modules
-------
convert_safe
    Weight-map path validation and a ``trust_remote_code`` scanner.
download_safe
    Bounded, timeout-limited downloads with streaming SHA-256
    verification against an expected HF oid / OCI digest.
"""

from .convert_safe import assert_no_trust_remote_code, validate_weight_map_part
from .download_safe import (
    DEFAULT_TIMEOUT_S,
    MAX_MANIFEST_SIZE,
    MAX_TOKEN_SIZE,
    download_bytes_bounded,
    download_file_verified,
    sha256_file,
    sha256_hex,
    verify_digest,
)

__all__ = [
    "assert_no_trust_remote_code",
    "validate_weight_map_part",
    "DEFAULT_TIMEOUT_S",
    "MAX_MANIFEST_SIZE",
    "MAX_TOKEN_SIZE",
    "download_bytes_bounded",
    "download_file_verified",
    "sha256_file",
    "sha256_hex",
    "verify_digest",
]

__version__ = "0.1.0"
