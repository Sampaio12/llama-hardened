# Patches

Unified diffs for the C++ fixes, against upstream
[ggml-org/llama.cpp](https://github.com/ggml-org/llama.cpp) commit
`7258196bf3df9cd7d78e8a00111f5412cf8c55da`.

## How to apply

```bash
cd llama.cpp   # at commit 7258196bf3df9cd7d78e8a00111f5412cf8c55da
git apply /path/to/llama-hardened/patches/*.diff
```

Apply with **`git apply`**. All 10 diffs were verified with
`git apply --check` **and** with a real `git apply` on a scratch copy
of the upstream tree at the audited commit (all 10 applied, exit 0).
Hunk headers were computed from the audited files, and every hunk
ends with at least one unchanged context line (a hunk ending exactly
on a changed line is rejected by both `git apply` and GNU `patch` —
found the hard way while verifying these).

**GNU `patch` note:** GNU patch 2.7.6 rejects `02-jinja-limits.diff`
(the `runtime.cpp` hunk) and `03-gguf-alignment.diff` even with
default fuzz, although their context lines match the upstream files
byte-for-byte (verified) and `git apply` accepts them. `08` needed
fuzz 1 under GNU patch. Use `git apply` for these diffs.

## Patches

| # | File | Finding | Status |
|---|---|---|---|
| 01 | `patches/01-json-schema-repetition.diff` | F1 CRITICAL — `build_repetition` recursion | Verified, `git apply` clean. Replaces the whole function (upstream lines 18–45) with the iterative version; reference impl in `cpp/include/llama_hardening.hpp`, tested. |
| 02 | `patches/02-jinja-limits.diff` | F2/F3 — Jinja `range()` + string repetition | Verified, `git apply` clean. Two hunks: `common/jinja/value.cpp` (~466), `common/jinja/runtime.cpp` (~297). |
| 03 | `patches/03-gguf-alignment.diff` | GGUF M3 — alignment cap | Verified, `git apply` clean. Caps `general.alignment` at 1 MiB. The `ctx->size`-vs-file-size check is specified, not diffed (needs the file size plumbed into `gguf_init_from_file()`). |
| 04 | `patches/04-vocab-duplicate-token.diff` | GGUF M1 — duplicate tokens | Verified, `git apply` clean. `src/llama-vocab.cpp` (~2878, ~2905): throw instead of `GGML_ASSERT`. |
| 05 | `patches/05-io-read-string.diff` | GGUF M5 — `read_string` alloc | Verified, `git apply` clean **as text**. Compiling it needs a `remaining()` method plumbed through `llama_io_read_i` — the diff references it; that plumbing is not in the diff. Reference logic in `llama_hardening.hpp::safe_read_string_len`, tested. |
| 06 | `patches/06-gguf-split.diff` | GGUF M6/M7 — split metadata, `--split-max-tensors`, duplicate tensor | Verified, `git apply` clean. Needs `<cstdlib>`/`<climits>` for `std::strtol`/`INT_MAX` if not already included by `gguf-split.cpp`. |
| 07 | `patches/07-download-hardening.diff` | M1/M6 — safe parsing, regex escape, Docker tag | Verified, `git apply` clean **as text**. Two helpers must exist before it compiles: `llama_hardening::safe_stoi` (ship `cpp/include/llama_hardening.hpp` alongside, or inline the `from_chars` logic) and a `common_regex_escape()` helper (small, not shipped — escape regex metacharacters in a string). The Docker tag-validation point is in the diff; the strict character class is specified in HARDENING.md. |
| 08 | `patches/08-server-defaults.diff` | Server H1/H3 — CORS defaults, connect code | Verified, `git apply` clean. Three hunks: `common/common.h` (~678), `tools/server/server-http.cpp` (~440), `tools/server/server-context.cpp` (~5697). |
| 09 | `patches/09-queue-limits.diff` | F4 — bounded queues | Verified, `git apply` clean. Callers must translate `post()` returning -1 into HTTP 429. Deferred-task TTL on dequeue is specified, not diffed. |
| 10 | `patches/10-mmap-truncation.diff` | GGUF M2/M4 — fstat before mmap, no zero-fill | Verified, `git apply` clean. `src/llama-mmap.cpp` (~526, ~721). Needs `<sys/stat.h>` for `fstat`/`struct stat` if not already included. |

## What is intentionally not a diff

- Python conversion/download fixes: shipped as the
  `python/llama_hardening/` package, not as diffs against
  `conversion/*.py` / `common/download.cpp` (the C++ download
  hardening that needs new struct fields is specified in
  HARDENING.md).
- The GGUF reader fixes: shipped as the whole patched file in
  `patched/gguf-py/gguf/gguf_reader.py` (the file is small and the
  fixes are local).
- Server auth/jail/quota/rate-limit/TLS/MCP fixes: specified in
  AUDIT.md/HARDENING.md; the exact handler sites were verified for
  the *problem* but the fix touches several functions, so no diff is
  claimed.
- Latent items (GGUF L1–L11, server L1–L6, F15–F18): documented in
  AUDIT.md, no diffs.

## Verification log

- Context lines of every hunk were compared byte-for-byte against the
  audited upstream files (Python comparison script; 0 mismatches).
- Hunk header counts were recomputed mechanically (all consistent).
- `git apply --check` on the audit tree at commit `7258196…`: all 10
  pass.
- Real `git apply` on a scratch copy of the upstream tree: all 10
  applied, exit 0, no rejects.
- GNU `patch` 2.7.6 `--dry-run -p1`: 7/10 clean; `02` (runtime.cpp
  hunk) and `03` rejected despite byte-exact context; `08` needed
  fuzz 1. Treated as a GNU patch quirk; `git apply` is the supported
  method. No upstream code was executed during verification.
