# Hardening guide

How each audit finding is fixed in this repo, how to use the fixes, and
what is specified but not yet shipped as a diff. Findings are indexed
as in [AUDIT.md](AUDIT.md).

## Python helpers (`python/llama_hardening/`, stdlib only)

### Conversion safety — `convert_safe.py`

```python
from llama_hardening.convert_safe import (
    validate_weight_map_part, assert_no_trust_remote_code,
)

# H2: reject absolute / escaping weight-map parts before opening them.
path = validate_weight_map_part("model-00001-of-00002.safetensors", dir_model)

# H1: CI / pre-conversion gate — raises ValueError listing every hit.
assert_no_trust_remote_code("conversion/")
```

Rules the helpers enforce:

- **H1:** `trust_remote_code` must never be hard-coded `True`. The only
  acceptable form is an explicit user flag (`--trust-remote-code`)
  threaded through as a parameter, default `False`. The scanner matches
  real code (token stream), not mentions in comments/docstrings.
- **H2:** a weight-map value must be relative, must not contain `..`,
  and must resolve (symlinks followed) inside the model directory.
- **L1:** always call `np.load(path, allow_pickle=False)` explicitly —
  `conversion/hy_v4_flash.py:147` and `conversion/tiny_voca.py:428`
  need that one-word change each.

### Download safety — `download_safe.py`

```python
from llama_hardening.download_safe import (
    download_file_verified, download_bytes_bounded, is_allowed_url,
)

# H3/H4/M5: stream, verify, enforce caps. Deletes the partial on mismatch.
download_file_verified(url, "model.gguf", "sha256:<64 hex>")

# H4: small responses (token 1 MiB, manifest 16 MiB), 30 s timeout.
body = download_bytes_bounded(url, max_size=16 * 1024 * 1024, timeout=30)

# M7: SSRF policy — HTTPS only, allow-list, private-IP block.
is_allowed_url(url, allowed_hosts={"huggingface.co"})
```

Rules:

- **H3:** never trust downloaded bytes without a hash. The expected
  digest is the HF oid or the OCI digest (`sha256:<hex>`); a malformed
  expected digest raises instead of passing.
- **H4:** every remote fetch gets a size cap and a timeout. Caps:
  token 1 MiB, manifest 16 MiB, blob 64 GiB sanity cap.
- **M2:** downloads use a unique same-directory temporary file created
  with restrictive permissions, stream to disk, fsync, verify the hash,
  then atomically replace the destination. A symlink destination is
  rejected; failed downloads remove only their own temporary file.
- **M4:** a cached file is only reused if `verify_file_digest()` passes.
  A missing ETag / failed HEAD is never a reason to trust stale bytes.
- **M7:** default policy is HTTPS-only; URL credentials and non-standard
  ports are rejected. Every redirect is revalidated against the host
  allowlist and private/reserved-IP policy, including IPv4-mapped IPv6.
  DNS rebinding (resolve-then-check TOCTOU) remains a known residual:
  production use should pin the resolved IP or enforce outbound egress
  filtering. The helper deliberately blocks non-global benchmark and
  documentation ranges rather than treating them as public.

CLI (no install needed):

```bash
PYTHONPATH=python python3 -m llama_hardening scan-trust <path>
PYTHONPATH=python python3 -m llama_hardening check-weight-map <dir_model> <part...>
PYTHONPATH=python python3 -m llama_hardening sha256 <file>
PYTHONPATH=python python3 -m llama_hardening fetch <url> <dest> <sha256>
PYTHONPATH=python python3 -m llama_hardening fetch-bounded <url> [--max-size N]
```

## Patched GGUF reader (`patched/gguf-py/gguf/gguf_reader.py`)

Drop-in replacement for upstream `gguf-py/gguf/gguf_reader.py` at the
audited commit. Changes, all marked `HARDENED` in the file:

- **H1:** `_get()` bounds-checks every read against the mapped file
  size and raises `ValueError` on truncation. Resource caps now limit
  strings to 1 MiB, arrays to 1,000,000 elements, tensors to 1,000,000,
  and metadata fields to 100,000 before large loops or allocations.
- **H2:** `_build_tensors()` rejects zero/negative dims, requires
  `n_elems > 0`, requires quantized element counts to be whole blocks,
  and requires the tensor data offset to lie inside the data section
  and be aligned.

The reader retains the upstream API, but also applies conservative
resource caps: strings and arrays at 1,000,000 units, tensors at 1,000,000,
and metadata fields at 100,000. The file still needs the rest of
`gguf-py` (`gguf.constants`, `gguf.quants`) to import; the test suite
loads it with stubs carrying the upstream type/constant values.

## C++ helpers (`cpp/include/llama_hardening.hpp`)

Header-only, C++17, no dependencies. Reference implementations for the
C++ fixes; the patches in `patches/` apply the same logic to the
upstream files.

| Helper | Finding | Behaviour |
|---|---|---|
| `safe_stoi(text, fallback)` | M1 | `from_chars`, never throws, clamps on overflow, rejects trailing garbage. |
| `build_repetition(item, min, max, sep)` | F1 | Iterative; explicit `kUnboundedItems` sentinel; correct zero-to-N optional tails; 1 MiB grammar output cap. |
| `safe_range_count(start, stop, step)` | F2 | `__int128` count, -1 when invalid or over 100,000 elements. |
| `repeat_string_checked(str, n, out)` | F3 | Pre-checks `n*size` against a 1 MiB budget; leaves `out` untouched on refusal. |
| `constant_time_equal(a, b)` | M5 | No early exit on mismatch. |
| `safe_read_string_len(len, remaining)` | GGUF M5 | `len <= remaining` and `<= 1 MiB` before allocating. |
| `valid_ctx_size(n)` | F8 | 0 allowed (loaded from model), else 1..1 MiB. |
| `kMaxGrammarSize` (1 MiB) | F11 | Cap for total grammar size. |

Build and run the tests (only the new header is compiled):

```bash
g++ -std=c++17 -Wall -Wextra -I cpp/include cpp/tests/test_hardening.cpp -o /tmp/test_hardening
/tmp/test_hardening
```

## C++ patches (`patches/`, apply with `git apply`)

See [PATCHES.md](PATCHES.md) for per-patch status. In short:

1. `01-json-schema-repetition.diff` — F1 iterative `build_repetition`.
2. `02-jinja-limits.diff` — F2/F3 Jinja caps.
3. `03-gguf-alignment.diff` — GGUF M3 alignment cap (1 MiB).
4. `04-vocab-duplicate-token.diff` — GGUF M1 throw, don't abort.
5. `05-io-read-string.diff` — GGUF M5 length check before alloc.
6. `06-gguf-split.diff` — GGUF M6/M7 type checks, `--split-max-tensors` validation, duplicate-tensor throw.
7. `07-download-hardening.diff` — M1/M6 safe parsing, regex escape, Docker tag validation.
8. `08-server-defaults.diff` — H1 safe CORS defaults, H3 no connect-code leak.
9. `09-queue-limits.diff` — F4 bounded queues, 429 when full.
10. `10-mmap-truncation.diff` — M2 fstat before mmap, M4 throw on short read.

## Specified but not shipped as diffs

These fixes are specified here because their exact insertion context
was not verified line-by-line in the audit tree, or they need
interface plumbing. Do not treat them as done.

- **M3 (HF cache):** canonicalise paths (`canonical`/`weakly_canonical`)
  + `is_relative` on the canonical path; reject symlink snapshot
  entries; copy, not rename, in degraded mode.
- **M2 (C++ partial):** open `.partial` with `O_EXCL|O_NOFOLLOW`, fail
  on symlink. (Python side ships.)
- **H3 (C++ blob hash):** stream SHA-256 in the download path, compare
  to HF oid / OCI digest before finalising into the cache; fail the
  download on mismatch and delete the partial.
- **H4 (C++ caps):** add `max_size` + timeout to `common_remote_params`
  and enforce in `common_remote_get_content` (1 MiB token, 16 MiB
  manifest, 30 s).
- **M4 (C++ cache):** on a cache hit, verify `Content-Length` and hash;
  if revalidation is impossible, warn loudly and re-download.
- **M7 (C++ SSRF):** apply the `is_allowed_url` policy (HTTPS default,
  allow-list, private-IP block) in the downloader and CORS proxy.
- **H2 (server tools jail):** require `--api-key` for `/tools` even on
  loopback; jail `tools_io` to `--tools-root` (canonicalise +
  containment, same pattern as conversion H2).
- **H4/F5 (POST /models):** API key + admin scope, model allow-list,
  disk quota, concurrency cap in the `POST /models` handler.
- **M2 (server limits):** payload max size, `n_predict` clamped to
  `n_ctx`, shorter timeouts, per-client rate limiting.
- **M3–M7, F7, F9–F14, L1–L6, F15–F18:** see AUDIT.md for the specified
  behaviour of each.
- **Patch dependencies** (see PATCHES.md): `common_regex_escape()`
  helper (07), `llama_hardening.hpp` include in `download.cpp` (07),
  a `remaining()` method on `llama_io_read_i` (05), `<cstdlib>` /
  `<climits>` for `strtol` in gguf-split (06).

## Principles applied throughout

1. **Validate before use** — bounds-check, type-check, and
   containment-check untrusted input before allocating or opening
   anything from it.
2. **Throw, don't abort** — a corrupt model file is a load error, never
   a process abort (`GGML_ASSERT`/`GGML_ABORT` → `std::runtime_error`).
3. **Verify before trusting** — downloads and cache hits are only
   trusted after a hash check.
4. **Fail closed** — unknown/oversized/unverifiable input is rejected,
   not defaulted to permissive.
5. **Safe defaults** — localhost CORS, no credentials, auth required,
   caps on by default.
