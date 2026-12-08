# llama-hardened

A hardened partial tree of [llama.cpp](https://github.com/ggml-org/llama.cpp),
built from an audit of upstream commit
`7258196bf3df9cd7d78e8a00111f5412cf8c55da`.

**Upstream credit:** all original code belongs to
[ggml-org/llama.cpp](https://github.com/ggml-org/llama.cpp), MIT License,
© 2023-2026 The ggml authors. See [LICENSE](LICENSE). This repository is
**not** the upstream project and is not affiliated with it: it is a
hardening overlay — a patched copy of one Python file, a set of unified
diffs for the C++ fixes, small standalone helper libraries, documentation
of every audit finding, and tests. **Only one upstream file is copied in
full** (`patched/gguf-py/gguf/gguf_reader.py`, patched); everything else
is a diff, a doc, or new code written for this project.

Português: [README-pt.md](README-pt.md)

## What was audited

Upstream commit `7258196bf3df9cd7d78e8a00111f5412cf8c55da`, read-only, in
the audit tree. No upstream code was executed. Findings cover:

- **Conversion / Python** — `trust_remote_code=True` (RCE), weight-map
  path traversal, unverified downloads, unbounded fetches, unsafe
  `std::stoi`/`std::regex` on remote strings, symlink-following partial
  files, weak HF-cache path checks, SSRF.
- **GGUF / model parsing** — unchecked `gguf_reader.py` reads (truncated
  file → 1e9-iteration hang/OOM), duplicate-token aborts, mmap without
  truncation defence, uncapped `general.alignment`, silent zero-fill of
  truncated reads, 4 GiB allocations from untrusted lengths.
- **Server HTTP** — unauthenticated-by-default server, CORS `*` with
  credentials, `/props` leaking the llama-connect share code, router
  `POST /models` triggering arbitrary Hugging Face downloads, no rate or
  size limits, predictable IDs, TLS downgrade.
- **CLI / templates / grammar** — **F1 (CRITICAL)**: `build_repetition`
  infinite recursion on an ordinary typed array schema without
  `maxItems`; unbounded Jinja `range()` and string repetition; unbounded
  server queues; no JSON nesting-depth limit; integer overflows.

Full evidence (file:line for every finding): [AUDIT.md](AUDIT.md).

## What is in this repo

| Path | What it is |
|---|---|
| `patched/gguf-py/gguf/gguf_reader.py` | The one copied upstream file, with GGUF H1/H2 checks and H3 resource caps applied. Drop-in replacement in a `gguf-py` tree. |
| `python/llama_hardening/` | Stdlib-only Python helpers: weight-map validation, `trust_remote_code` scanner, bounded + SHA-256-verified downloads, redirect-aware SSRF policy. |
| `cpp/include/llama_hardening.hpp` | Header-only C++ helpers: `safe_stoi`, iterative `build_repetition`, Jinja range/repeat caps, constant-time key compare, `safe_read_string_len`. |
| `cpp/tests/test_hardening.cpp` | Test program for the C++ helpers. |
| `patches/` | 10 unified diffs for the C++ fixes, each verified against the audited upstream code. Apply with `git apply`. |
| `tests/test_llama_hardened.py` | Python unittest suite (stdlib only). |
| `AUDIT.md` | Every finding with file:line evidence. |
| `HARDENING.md` | What each fix does and how to use it. |
| `PATCHES.md` | Per-patch status, verification method, and known gaps. |
| `SECURITY.md` / `CONTRIBUTING.md` | Disclosure policy and contribution rules. |

## Quick start

```bash
# Python helpers (no install needed; stdlib only)
PYTHONPATH=python python3 -m llama_hardening scan-trust path/to/conversion
PYTHONPATH=python python3 -m llama_hardening check-weight-map models/mymodel model-00001-of-00002.safetensors
PYTHONPATH=python python3 -m llama_hardening fetch https://example.com/model.gguf model.gguf sha256:<64-hex>

# Tests
python3 -m unittest discover -s tests -v  # 32 Python tests

# C++ helper tests (only the new header is compiled — never upstream code)
g++ -std=c++17 -Wall -Wextra -I cpp/include cpp/tests/test_hardening.cpp -o /tmp/test_hardening
/tmp/test_hardening

# Apply the C++ patches to an upstream checkout at the audited commit
cd llama.cpp   # at commit 7258196bf3df9cd7d78e8a00111f5412cf8c55da
git apply /path/to/llama-hardened/patches/*.diff
```

## What this does NOT do

- It does not build llama.cpp and does not ship a model, a server, or
  binaries. The C++ patches are source-level fixes to be applied to an
  upstream checkout and built there.
- It does not claim every finding is fixed in code. Some fixes are
  specified in [HARDENING.md](HARDENING.md) / [PATCHES.md](PATCHES.md)
  (with the exact upstream context that still needs a hunk), rather than
  shipped as a diff, where the surrounding code was not verified
  line-by-line. Those are marked honestly.
- It does not execute model code, load models, or contact any server.
  The Python helpers only validate and download with verification.

## Security

See [SECURITY.md](SECURITY.md). Do not open a public issue for a
vulnerability in this hardening work — use the contact there.
