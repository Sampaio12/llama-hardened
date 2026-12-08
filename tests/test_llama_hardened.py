"""Tests for llama-hardened (stdlib unittest only).

Covers:
  * patched GGUFReader bounds check (truncated file -> ValueError,
    valid minimal GGUF parses, bad tensor dims rejected)
  * weight_map validation (absolute, ../, symlink escape, normal)
  * trust_remote_code scanner (finds True in a sample, clean tree passes)
  * download SHA-256 verify (match / mismatch, bounded fetch cap)
  * read_string length-cap logic (mirrors cpp safe_read_string_len)

Run:  python3 -m unittest discover -s tests -v   (from the repo root)

The patched gguf_reader.py is loaded with stubbed ``gguf.constants``
and ``gguf.quants`` modules, because this repo intentionally ships only
that one file from gguf-py (see patched/gguf-py/gguf/gguf_reader.py).
The stubs carry the exact constant values from upstream
gguf-py/gguf/constants.py (GGUF_MAGIC 0x46554747, GGUF_VERSION 3,
GGUF_DEFAULT_ALIGNMENT 32, GGML_MAX_DIMS 4, F32 (1, 4)).
"""

from __future__ import annotations

import hashlib
import importlib.util
import struct
import sys
import tempfile
import unittest
from enum import IntEnum
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))

from llama_hardening.convert_safe import (
    assert_no_trust_remote_code,
    find_trust_remote_code,
    validate_weight_map_part,
)
from llama_hardening.download_safe import (
    download_bytes_bounded,
    is_allowed_url,
    normalise_digest,
    sha256_file,
    sha256_hex,
    verify_digest,
    verify_file_digest,
)

# ---------------------------------------------------------------------------
# Patched GGUFReader, loaded with stubbed gguf.constants / gguf.quants
# ---------------------------------------------------------------------------

class GGMLQuantizationType(IntEnum):
    F32 = 0
    F16 = 1
    Q4_0 = 2


class GGUFValueType(IntEnum):
    UINT8 = 0
    INT8 = 1
    UINT16 = 2
    INT16 = 3
    UINT32 = 4
    INT32 = 5
    FLOAT32 = 6
    BOOL = 7
    STRING = 8
    ARRAY = 9
    UINT64 = 10
    INT64 = 11
    FLOAT64 = 12


class GGUFEndian(IntEnum):
    LITTLE = 0
    BIG = 1


def _load_patched_reader():
    import types
    import numpy as np

    constants = types.ModuleType("gguf.constants")
    constants.GGML_MAX_DIMS = 4
    constants.GGML_QUANT_SIZES = {
        GGMLQuantizationType.F32: (1, 4),
        GGMLQuantizationType.F16: (1, 2),
        GGMLQuantizationType.Q4_0: (32, 18),
    }
    constants.GGUF_DEFAULT_ALIGNMENT = 32
    constants.GGUF_MAGIC = 0x46554747
    constants.GGUF_VERSION = 3
    constants.GGMLQuantizationType = GGMLQuantizationType
    constants.GGUFValueType = GGUFValueType
    constants.GGUFEndian = GGUFEndian

    quants = types.ModuleType("gguf.quants")
    quants.quant_shape_to_byte_shape = lambda shape, t: shape

    pkg = types.ModuleType("gguf")
    pkg.__path__ = []
    sys.modules.setdefault("gguf", pkg)
    sys.modules["gguf.constants"] = constants
    sys.modules["gguf.quants"] = quants

    path = ROOT / "patched" / "gguf-py" / "gguf" / "gguf_reader.py"
    spec = importlib.util.spec_from_file_location("gguf.gguf_reader_patched", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["gguf.gguf_reader_patched"] = mod
    spec.loader.exec_module(mod)
    return mod


_READER = _load_patched_reader()
GGUFReader = _READER.GGUFReader


def _gguf_bytes(*, tensor_dims=(4,), tensor_type=0, truncate_to=None,
                kv_arch="llama", tensor_data=b"\x00" * 16):
    """Build a minimal valid GGUF v3 file in memory.

    Header: magic, version 3, tensor_count=1, kv_count=1.
    KV: "general.architecture" = STRING kv_arch.
    Tensor: name "w", dims, type, offset 0, data = tensor_data.
    Data section starts at the 32-byte alignment boundary.
    """
    out = bytearray()
    out += struct.pack("<I", 0x46554747)   # magic "GGUF"
    out += struct.pack("<I", 3)            # version
    out += struct.pack("<Q", 1)            # tensor_count
    out += struct.pack("<Q", 1)            # kv_count
    key = b"general.architecture"
    out += struct.pack("<Q", len(key)) + key
    out += struct.pack("<I", 8)            # GGUFValueType.STRING
    out += struct.pack("<Q", len(kv_arch)) + kv_arch.encode()
    name = b"w"
    out += struct.pack("<Q", len(name)) + name
    out += struct.pack("<I", len(tensor_dims))
    for d in tensor_dims:
        out += struct.pack("<Q", d)
    out += struct.pack("<I", tensor_type)  # GGML type
    out += struct.pack("<Q", 0)            # tensor offset
    # pad to 32-byte alignment, then tensor data
    pad = (-len(out)) % 32
    out += b"\x00" * pad
    out += tensor_data
    if truncate_to is not None:
        return bytes(out[:truncate_to])
    return bytes(out)


class TestGGUFReaderBounds(unittest.TestCase):
    def _write(self, data: bytes) -> Path:
        tmp = Path(tempfile.mkdtemp())
        p = tmp / "test.gguf"
        p.write_bytes(data)
        return p

    def test_valid_minimal_gguf_parses(self):
        reader = GGUFReader(self._write(_gguf_bytes()))
        self.assertEqual(reader.get_field("general.architecture").contents(), "llama")
        self.assertEqual(len(reader.tensors), 1)
        self.assertEqual(reader.tensors[0].name, "w")
        self.assertEqual(reader.tensors[0].n_elements, 4)
        self.assertEqual(reader.tensors[0].data.tolist(), [0.0] * 4)

    def test_truncated_header_raises(self):
        # Cut inside the KV section: declared lengths point past EOF.
        with self.assertRaises(ValueError):
            GGUFReader(self._write(_gguf_bytes(truncate_to=20)))

    def test_truncated_tensor_data_raises(self):
        # Header + metadata intact, tensor bytes cut off.
        full = _gguf_bytes()
        with self.assertRaises(ValueError):
            GGUFReader(self._write(full[:-8]))

    def test_truncated_string_length_raises(self):
        # A file whose string length field claims more than remains.
        data = bytearray(_gguf_bytes())
        # kv string length lives at offset 4+4+8+8 = 24 (key len) ... easier:
        # Layout: header ends at 24; key length at 24; key bytes at 32..51;
        # type at 52..55; string length at 56..63.
        struct.pack_into("<Q", data, 56, 10**9)
        with self.assertRaises(ValueError):
            GGUFReader(self._write(bytes(data)))

    def test_zero_dim_tensor_rejected(self):
        with self.assertRaises(ValueError):
            GGUFReader(self._write(_gguf_bytes(tensor_dims=(0,))))

    def test_array_count_cap_rejected_before_iteration(self):
        data = bytearray(_gguf_bytes())
        # Replace the architecture STRING value with ARRAY(STRING, 1_000_001).
        struct.pack_into("<I", data, 52, int(GGUFValueType.ARRAY))
        struct.pack_into("<I", data, 56, int(GGUFValueType.STRING))
        struct.pack_into("<Q", data, 60, 1_000_001)
        with self.assertRaises(ValueError):
            GGUFReader(self._write(bytes(data)))

    def test_tensor_and_metadata_count_caps_rejected(self):
        tensor_count = bytearray(_gguf_bytes())
        struct.pack_into("<Q", tensor_count, 8, 1_000_001)
        with self.assertRaises(ValueError):
            GGUFReader(self._write(bytes(tensor_count)))

        metadata_count = bytearray(_gguf_bytes())
        struct.pack_into("<Q", metadata_count, 16, 100_001)
        with self.assertRaises(ValueError):
            GGUFReader(self._write(bytes(metadata_count)))

    def test_tensor_dimension_product_does_not_wrap(self):
        huge = (2**64 - 1, 2**64 - 1)
        with self.assertRaises(ValueError):
            GGUFReader(self._write(_gguf_bytes(tensor_dims=huge)))

    def test_quantized_non_block_multiple_rejected(self):
        # Q4_0 (block 32) with 4 elements is not a whole number of blocks.
        with self.assertRaises(ValueError):
            GGUFReader(self._write(_gguf_bytes(tensor_dims=(4,), tensor_type=2,
                                               tensor_data=b"\x00" * 18)))


class TestWeightMap(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "model-00001-of-00002.safetensors").write_bytes(b"x")
        (self.tmp / "weights").mkdir()
        (self.tmp / "weights" / "part.safetensors").write_bytes(b"x")

    def test_normal_part_ok(self):
        p = validate_weight_map_part("model-00001-of-00002.safetensors", self.tmp)
        self.assertTrue(p.is_file())

    def test_subdir_part_ok(self):
        p = validate_weight_map_part("weights/part.safetensors", self.tmp)
        self.assertTrue(p.is_file())

    def test_absolute_rejected(self):
        with self.assertRaises(ValueError):
            validate_weight_map_part("/etc/passwd", self.tmp)
        with self.assertRaises(ValueError):
            validate_weight_map_part(str(self.tmp / "model-00001-of-00002.safetensors"),
                                     self.tmp)

    def test_parent_traversal_rejected(self):
        with self.assertRaises(ValueError):
            validate_weight_map_part("../secret.safetensors", self.tmp)
        with self.assertRaises(ValueError):
            validate_weight_map_part("weights/../../secret.safetensors", self.tmp)

    def test_symlink_escape_rejected(self):
        outside = Path(tempfile.mkdtemp()) / "outside.safetensors"
        outside.write_bytes(b"secret")
        (self.tmp / "evil.safetensors").symlink_to(outside)
        with self.assertRaises(ValueError):
            validate_weight_map_part("evil.safetensors", self.tmp)

    def test_missing_file_rejected(self):
        with self.assertRaises(FileNotFoundError):
            validate_weight_map_part("nope.safetensors", self.tmp)


class TestTrustRemoteCodeScanner(unittest.TestCase):
    def test_finds_true(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.py"
            p.write_text("AutoTokenizer.from_pretrained(d, trust_remote_code=True)\n")
            hits = find_trust_remote_code(d)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0][1], 1)
            with self.assertRaises(ValueError):
                assert_no_trust_remote_code(d)

    def test_clean_tree_passes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.py"
            p.write_text("AutoTokenizer.from_pretrained(d, trust_remote_code=False)\n")
            self.assertEqual(find_trust_remote_code(d), [])
            assert_no_trust_remote_code(d)  # must not raise

    def test_patched_tree_is_clean(self):
        # This repo's own Python must contain no trust_remote_code=True.
        assert_no_trust_remote_code(ROOT / "python")


class TestDownloadVerify(unittest.TestCase):
    def test_sha256_match(self):
        data = b"hello gguf"
        self.assertTrue(verify_digest(data, sha256_hex(data)))
        self.assertTrue(verify_digest(data, "sha256:" + sha256_hex(data)))

    def test_sha256_mismatch(self):
        data = b"hello gguf"
        self.assertFalse(verify_digest(data, sha256_hex(b"tampered")))
        with self.assertRaises(ValueError):
            verify_digest(data, "not-a-digest")

    def test_sha256_file(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"abc")
            name = f.name
        try:
            self.assertEqual(sha256_file(name), hashlib.sha256(b"abc").hexdigest())
            self.assertTrue(verify_file_digest(name, hashlib.sha256(b"abc").hexdigest()))
            self.assertFalse(verify_file_digest(name, hashlib.sha256(b"xyz").hexdigest()))
        finally:
            Path(name).unlink(missing_ok=True)

    def test_bounded_fetch_rejects_private_ip(self):
        # SSRF policy: loopback / metadata hosts are never fetched.
        with self.assertRaises(ValueError):
            download_bytes_bounded("http://127.0.0.1:8080/model.gguf")
        with self.assertRaises(ValueError):
            download_bytes_bounded("http://169.254.169.254/latest/meta-data/")

    def test_bounded_fetch_rejects_http_by_default(self):
        with self.assertRaises(ValueError):
            download_bytes_bounded("http://example.com/model.gguf")

    def test_is_allowed_url(self):
        from unittest.mock import patch
        with patch("llama_hardening.download_safe._host_is_private_ip", return_value=False):
            self.assertTrue(is_allowed_url("https://huggingface.co/model.gguf"))
            self.assertTrue(
                is_allowed_url("https://huggingface.co/m.gguf",
                               allowed_hosts={"huggingface.co"}))
        self.assertFalse(is_allowed_url("http://huggingface.co/model.gguf"))
        self.assertFalse(is_allowed_url("https://127.0.0.1/model.gguf"))
        self.assertFalse(is_allowed_url("https://169.254.169.254/x"))
        self.assertFalse(is_allowed_url("https://[::ffff:127.0.0.1]/model.gguf"))
        self.assertFalse(is_allowed_url("https://198.18.0.1/model.gguf"))
        self.assertFalse(is_allowed_url("https://huggingface.co:8443/model.gguf"))
        self.assertFalse(is_allowed_url("https://user:pass@huggingface.co/model.gguf"))
        self.assertFalse(
            is_allowed_url("https://evil.example/m.gguf",
                           allowed_hosts={"huggingface.co"}))

    def test_redirect_policy_rejects_private_and_off_allowlist_hosts(self):
        import urllib.request
        from llama_hardening.download_safe import _PolicyRedirectHandler
        handler = _PolicyRedirectHandler({"huggingface.co"})
        request = urllib.request.Request("https://huggingface.co/model.gguf")
        with self.assertRaises(ValueError):
            handler.redirect_request(request, None, 302, "Found", {}, "http://127.0.0.1/secret")
        with self.assertRaises(ValueError):
            handler.redirect_request(request, None, 302, "Found", {}, "https://evil.example/model.gguf")

    def test_download_limits_are_bounded(self):
        from llama_hardening.download_safe import _validate_limits, MAX_MANIFEST_SIZE, MAX_TIMEOUT_S
        for max_size, timeout in ((0, 30), (MAX_MANIFEST_SIZE + 1, 30), (1024, 0), (1024, MAX_TIMEOUT_S + 1), (True, 30)):
            with self.subTest(max_size=max_size, timeout=timeout):
                with self.assertRaises(ValueError):
                    _validate_limits(max_size, timeout, MAX_MANIFEST_SIZE)

    def test_bounded_fetch_enforces_streamed_body_cap(self):
        from unittest.mock import patch
        from llama_hardening.download_safe import download_bytes_bounded

        class FakeResponse:
            headers = {}
            def __init__(self):
                self.done = False
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self, size):
                if self.done:
                    return b""
                self.done = True
                return b"12345"

        with patch("llama_hardening.download_safe.is_allowed_url", return_value=True), \
             patch("llama_hardening.download_safe._safe_urlopen", return_value=FakeResponse()):
            with self.assertRaises(ValueError):
                download_bytes_bounded("https://example.com/data", max_size=4)
        with patch("llama_hardening.download_safe.is_allowed_url", return_value=True), \
             patch("llama_hardening.download_safe._safe_urlopen", return_value=FakeResponse()):
            self.assertEqual(download_bytes_bounded("https://example.com/data", max_size=5), b"12345")

    def test_verified_download_writes_only_after_hash_match(self):
        from unittest.mock import patch
        from llama_hardening.download_safe import download_file_verified
        payload = b"verified model payload"

        class FakeResponse:
            headers = {"Content-Length": str(len(payload))}
            def __init__(self):
                self.done = False
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self, size):
                if self.done:
                    return b""
                self.done = True
                return payload

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "model.gguf"
            with patch("llama_hardening.download_safe.is_allowed_url", return_value=True), \
                 patch("llama_hardening.download_safe._safe_urlopen", return_value=FakeResponse()):
                result = download_file_verified("https://example.com/model.gguf", dest, sha256_hex(payload))
            self.assertEqual(result.read_bytes(), payload)
            self.assertFalse(list(Path(tmp).glob("*.partial")))

    def test_verified_download_discards_hash_mismatch(self):
        from unittest.mock import patch
        from llama_hardening.download_safe import download_file_verified
        payload = b"not the expected model"

        class FakeResponse:
            headers = {"Content-Length": str(len(payload))}
            def __init__(self):
                self.done = False
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self, size):
                if self.done:
                    return b""
                self.done = True
                return payload

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "model.gguf"
            with patch("llama_hardening.download_safe.is_allowed_url", return_value=True), \
                 patch("llama_hardening.download_safe._safe_urlopen", return_value=FakeResponse()):
                with self.assertRaises(ValueError):
                    download_file_verified("https://example.com/model.gguf", dest, sha256_hex(b"expected"))
            self.assertFalse(dest.exists())
            self.assertFalse(list(Path(tmp).glob("*.partial")))


class TestReadStringCap(unittest.TestCase):
    """Python mirror of cpp safe_read_string_len (GGUF M5 logic)."""

    @staticmethod
    def safe_len(declared: int, remaining: int, max_len: int = 1 << 20) -> bool:
        return declared <= max_len and declared <= remaining

    def test_ok(self):
        self.assertTrue(self.safe_len(10, 100))

    def test_declared_over_remaining(self):
        self.assertFalse(self.safe_len(10, 5))

    def test_4gib_claim_rejected(self):
        self.assertFalse(self.safe_len(0xFFFFFFFF, 100))

    def test_over_cap_rejected(self):
        self.assertFalse(self.safe_len(2 * 1024 * 1024, 10 * 1024 * 1024))


if __name__ == "__main__":
    unittest.main()
