# Audit — llama.cpp `7258196bf3df9cd7d78e8a00111f5412cf8c55da`

Audit of upstream [ggml-org/llama.cpp](https://github.com/ggml-org/llama.cpp),
commit `7258196bf3df9cd7d78e8a00111f5412cf8c55da`, MIT License
© 2023-2026 The ggml authors.

**Method.** Read-only review of the upstream tree. No upstream code was
executed, no model was loaded, no server was run. Every finding below was
confirmed by reading the cited file in the audit tree; line numbers refer
to that commit. Where the audit brief and the code disagreed, the code
wins and the discrepancy is noted inline (see "Corrections to the brief").

**Severity key.** H = high, M = medium, L = low, F = functional/crash
(the CLI/template/grammar track uses F-numbers as in the brief).

**Status key.** `fixed` = a fix ships in this repo (patched file, helper,
or diff). `specified` = the fix is specified in HARDENING.md/PATCHES.md
but no diff ships (context not verified line-by-line, or it needs
plumbing through an interface). `documented` = latent/secondary issue
recorded here, no fix shipped.

## Corrections to the brief (what the code actually shows)

- **Conversion H1:** `grep` finds 15 `trust_remote_code=True` hits in
  `conversion/`, but one (`conversion/nemotron.py:606`) is a *comment*.
  Real code occurrences: **14**. The scanner in this repo
  (`python/llama_hardening/convert_safe.py`) uses the token stream, so
  it reports 14, not 15.
- **GGUF H1/H2:** upstream `gguf-py/gguf/gguf_reader.py` at this commit
  is *already partially* hardened: string lengths are capped at
  `GGUF_MAX_STRING_LENGTH` (1 GiB) and checked against the file size,
  array lengths are capped at `GGUF_MAX_ARRAY_ELEMENTS` (1e9),
  `general.alignment` is checked for power-of-two and against the file
  size, duplicate tensors are rejected, and `_build_tensors` already
  checks `data_offs + n_bytes <= file size`. What was still missing —
  and what this repo fixes — is the **bounds check inside `_get()`**
  itself (a truncated file returned a short view, and callers trusted
  declared lengths), plus dim/block/alignment validation in
  `_build_tensors`. Note the existing 1e9 caps are still very large; the
  `_get()` bounds check is what makes them safe to *read*, not to
  *allocate* (see HARDENING.md).
- **Download H3:** upstream `common/download.cpp` already validates OCI
  digests for Docker manifests (`validate_oci_digest`, `sha256:<64 hex>`
  format check). What is still missing is hash verification of the
  *downloaded blob bytes* against that digest / the HF oid in the
  generic download path — that is the H3 fix shipped here (Python
  reference; C++ side specified).
- **Server H4/F5:** `POST /models` (`tools/server/server-models.cpp`)
  already validates the request by resolving the download plan first
  (try/catch around `common_download_get_hf_plan`, and rejects a plan
  that resolves no file). What is missing is *authorization and
  resource control* around it: no API-key/admin-scope requirement in
  the handler itself (auth lives in middleware and is skipped when no
  API key is configured), no allow-list, no disk quota, no concurrency
  cap.
- **GGUF M3:** `ggml/src/gguf.cpp` already checks alignment for
  power-of-two and checks `mem_size` for overflow before `ggml_init`.
  What is missing is a *cap* on the alignment value and validation of
  `ctx->size` against the bytes actually remaining in the file.

## 1. Conversion / Python

### H1 — `trust_remote_code=True` in 15 grep hits / 14 code sites (RCE) — fixed
`conversion/base.py:2615,2680,3035`; `chatglm.py:24,119`;
`deepseek.py:279`; `dream.py:21`; `glm.py:33`; `hunyuan.py:26,187`;
`kimi_linear.py:31`; `llada.py:24`; `minimax.py:30`; `nemotron.py:611`
(+ comment at `nemotron.py:606`). All are
`AutoTokenizer.from_pretrained(..., trust_remote_code=True)`.
Loading a tokenizer/config this way executes arbitrary Python shipped
in the model directory — a malicious or tampered model directory is
remote code execution at conversion time.
**Fix:** default `False`; enable only behind an explicit
`--trust-remote-code` flag. Ships as the token-stream scanner
`python/llama_hardening/convert_safe.py::assert_no_trust_remote_code`
(use as a pre-conversion / CI gate) and the CLI
`python -m llama_hardening scan-trust <path>`.

### H2 — `weight_map` values used verbatim as paths (traversal) — fixed
`conversion/base.py:271-287` (loads `model.safetensors.index.json`,
takes `weight_map.values()` as part names, opens
`self.dir_model / part_name` with no validation),
`conversion/qwen.py:1021-1031` (same pattern). A crafted index can
name `../../etc/...` or an absolute path.
**Fix:** `validate_weight_map_part()` in `convert_safe.py` — rejects
absolute paths and `..` escapes, resolves symlinks, and requires the
resolved path to stay inside `dir_model`; raises `FileNotFoundError`
for missing parts. CLI: `check-weight-map <dir_model> <part...>`.

### H3 — downloaded blobs never hash-verified — fixed (Python) / specified (C++)
`common/download.cpp`, `common/hf-cache.cpp`. Blobs are written to the
cache and trusted without comparing bytes to the HF oid / OCI digest.
(Docker manifest digests *are* format-validated — see corrections —
but the downloaded blob bytes are not hashed against them.)
**Fix:** `python/llama_hardening/download_safe.py::download_file_verified`
— streams through SHA-256, writes to `.partial`, verifies before
rename, deletes the partial on mismatch. C++ side (streaming hash in
`common_download_file_single*` + HF-cache finalisation) is specified
in HARDENING.md.

### H4 — `common_remote_get_content` unbounded — fixed (Python) / specified (C++)
`common/download.cpp:942,1006` (call sites for token/manifest fetches;
the helper itself has no size cap or timeout in its params).
**Fix:** `download_bytes_bounded()` — default caps 1 MiB (token) /
16 MiB (manifest), 30 s timeout, `Content-Length` pre-check, mid-stream
cap enforcement. C++ side (`common_remote_params` gains `max_size` +
timeout) is specified in HARDENING.md.

### M1 — uncaught `std::stoi` / `std::regex` on remote strings — fixed
`common/download.cpp:601-610,651` (`std::stoi(split.tag.substr(pos))`,
`std::stoi(tag_upper.substr(pos))` on filename/model tags);
`common/http.h:90` (`std::stoi(port_str)` on a URL port);
`common/download.cpp:781` (`std::regex pattern("(^|[-./])" + t + "[.-]")`
with `t` interpolated unescaped);
`common/download.cpp:781` region / plan resolution (exceptions from
plan resolution not uniformly contained).
**Fix:** `cpp/include/llama_hardening.hpp::safe_stoi` (`from_chars` +
clamp, never throws); `patches/07-download-hardening.diff` (stoi →
`safe_stoi`, regex-escape the tag, `from_chars` + 1..65535 port check).
`common_regex_escape()` must be added as a small helper (see
PATCHES.md). Plan-resolution try/catch already exists in the
`POST /models` handler; the remaining gap is uniform handling at the
other call sites (specified).

### M2 — download `.partial` follows symlinks — fixed (Python) / specified (C++)
`common/download.cpp:289` region (the `.partial` temporary file is
opened without `O_EXCL|O_NOFOLLOW`).
**Fix (Python):** `download_file_verified` removes a pre-existing or
symlinked `.partial` and opens with `"xb"` (exclusive create), and
refuses a symlinked destination. **C++:** open with
`O_EXCL|O_NOFOLLOW` and fail if the path is a symlink — specified in
HARDENING.md (insertion context not verified line-by-line).

### M3 — HF cache lexical-only path checks; symlink snapshot entries; destructive degraded mode — specified
`common/hf-cache.cpp`. Path containment is checked lexically
(`lexically_normal`), not on the canonical path, so a symlinked
snapshot entry can escape the cache; degraded mode renames (moves)
files destructively instead of copying.
**Fix (specified):** canonicalise (`std::filesystem::canonical` /
`weakly_canonical`) + `is_relative` check on the canonical path;
reject symlink snapshot entries (or resolve and re-check); copy, not
rename, in degraded mode. No diff ships — the exact functions were
not verified line-by-line.

### M4 — stale cached file trusted when HEAD fails / no ETag — fixed (Python) / specified (C++)
`common/download.cpp:385-400`: if the file exists and there is no
server ETag, the code logs "using cached file (no server etag)" and
returns a fake 304.
**Fix (Python):** never trust a cache entry without a hash —
`verify_file_digest()` must pass before reuse. **C++:** verify
`Content-Length` and hash on cache hit, and warn loudly (not debug)
when revalidation was impossible — specified in HARDENING.md.

### M5 — `convert_hf_to_gguf_update.py` unbounded download, no timeout/hash — fixed (Python)
Same pattern as H3/H4 in the updater script.
**Fix:** use `download_file_verified` / `download_bytes_bounded`
(stream, timeout 30 s, SHA-256 vs the checksum from the source).
The upstream script itself is not shipped here, so the fix is the
Python helper plus the instruction in HARDENING.md.

### M6 — Docker tag unsanitised — fixed (diff)
`common/download.cpp:1030-1039` (`common_docker_resolve_model` splits
`repo:tag`, defaults the tag to `latest`, and builds registry URLs and
a local filename from them with no validation).
**Fix:** `patches/07-download-hardening.diff` — validate repo/tag
against a strict character class before use (the diff adds the
validation point; the exact allow-list is in HARDENING.md).
Note: the OCI digest *format* validation already present in this
function is kept.

### M7 — no SSRF / private-IP controls on model URLs — fixed (Python) / specified (C++)
Model URLs (HF, Docker registry, CORS-proxy targets) are fetched with
no allow-list and no private-IP block.
**Fix (Python):** `is_allowed_url()` — HTTPS only by default,
opt-in `allowed_hosts` allow-list, explicit block-list of loopback /
RFC1918 / link-local (incl. `169.254.169.254`) / CGNAT / multicast /
reserved networks. Note: the block-list is explicit, not
`ip.is_private`, because sandboxed resolvers answer public names with
`198.18.0.0/15` (benchmarking range) — see `download_safe.py`.
**C++:** same policy in the downloader / CORS proxy — specified.

### L1 — `np.load` without `allow_pickle=False` — specified
`conversion/hy_v4_flash.py:147` (`np.load(path)`),
`conversion/tiny_voca.py:428` (`np.load(g2p_dir / "g2p.npz")`).
Modern NumPy defaults `allow_pickle` to `False`, but the call sites
must state it explicitly.
**Fix:** `np.load(path, allow_pickle=False)` at both sites (see
`convert_safe.safe_np_load_hint()`). No diff ships — two one-line
changes, listed in HARDENING.md.

## 2. GGUF / model parsing

### H1 — `gguf_reader.py` `_get()` has no bounds check (truncation → hang/OOM) — fixed
`gguf-py/gguf/gguf_reader.py:208-216,236-270`. `_get()` sliced
`self.data[offset:end_offs]` with no check; a truncated file returns
a short view and callers trust declared lengths — e.g. a declared
1e9-element array drives the loop in `_get_field_parts()` (lines
236-270 in the brief's numbering; the array loop) into a hang/OOM.
**Fix:** shipped in `patched/gguf-py/gguf/gguf_reader.py` — `_get()`
now raises `ValueError` on negative offset/count, offset past EOF,
or a read past EOF. Covered by `tests/test_llama_hardened.py`
(truncated header, truncated tensor data, corrupt string length).

### H2 — `_build_tensors` mis-parses on truncation — fixed
`gguf-py/gguf/gguf_reader.py:276-300,345-398`. Tensor dims,
`n_elems`, block alignment and contiguity were not all validated
(some checks already existed — see corrections).
**Fix:** shipped in the patched reader — zero/negative dims rejected,
`n_elems <= 0` rejected, quantized types require `n_elems %
block_size == 0`, tensor data offset must be inside the data section
and aligned to `self.alignment`. Covered by tests (zero-dim and
non-block-multiple tensors rejected; valid minimal GGUF parses).

### M1 — duplicate tokenizer tokens abort via `GGML_ASSERT` — fixed (diff)
`src/llama-vocab.cpp:2868-2905`: `token_to_id[word] = i` silently
overwrites on duplicates, then
`GGML_ASSERT(id_to_token.size() == token_to_id.size())` (line 2905)
aborts the process.
**Fix:** `patches/04-vocab-duplicate-token.diff` — detect the
duplicate at insert time and `throw std::runtime_error`; replace the
assert with a throwing check.

### M2 — mmap with no SIGBUS / truncation defence — fixed (diff)
`src/llama-mmap.cpp:708-754`: `mmap(NULL, file->size(), ...)` is
issued on the size recorded at open, with no re-stat.
**Fix:** `patches/10-mmap-truncation.diff` — `fstat()` immediately
before `mmap` and fail on a size mismatch.

### M3 — unbounded `general.alignment` + data size never validated vs file — fixed (diff, partial)
`ggml/src/gguf.cpp:616-620` (alignment only power-of-two checked),
`ggml/src/gguf.cpp:835-860` (overflow checks exist, but `ctx->size`
is never compared to the bytes remaining in the file before the
`ggml_init` alloc).
**Fix:** `patches/03-gguf-alignment.diff` caps alignment at 1 MiB.
The `ctx->size`-vs-remaining-bytes check needs the file size plumbed
into `gguf_init_from_file()` — specified in HARDENING.md, no hunk
ships.

### M4 — O_DIRECT read silently zero-fills a truncated file — fixed (diff)
`src/llama-mmap.cpp:508-540`: on short read (`ret == 0` at EOF) the
code `memset`s the remainder to zero and returns success.
**Fix:** `patches/10-mmap-truncation.diff` — throw
`std::runtime_error` instead of zero-filling.

### M5 — `llama_io_read_i::read_string` allocates up to 4 GiB from untrusted length — fixed (helper + diff)
`src/llama-io.cpp:12-19`: reads a `uint32_t` length, then
`std::vector<char> buf(str_size)` before reading anything.
**Fix:** `cpp/include/llama_hardening.hpp::safe_read_string_len`
(check `declared <= remaining` and `<= 1 MiB` before allocating) and
`patches/05-io-read-string.diff`. The diff needs a `remaining()`
method plumbed through the `llama_io_read_i` interface — see
PATCHES.md.

### M6 — gguf-split reads split metadata without a type check — fixed (diff)
`tools/gguf-split/gguf-split.cpp:461-462,481,525`:
`gguf_get_val_u16()` on `LLM_KV_SPLIT_NO` / `LLM_KV_SPLIT_COUNT`
without checking `gguf_get_kv_type()` first.
**Fix:** `patches/06-gguf-split.diff` — check the KV type before
reading the value.

### M7 — gguf-split duplicate tensor abort; `--split-max-tensors 0` divides by zero — fixed (diff)
`tools/gguf-split/gguf-split.cpp:140` (`atoi()` — returns 0 on
garbage), `:287-294` (`i_tensor % params.n_split_tensors` divides by
zero when it is 0); `ggml/src/gguf.cpp:1405-1413` (`gguf_add_tensor`
`GGML_ABORT`s on a duplicate tensor name).
**Fix:** `patches/06-gguf-split.diff` — `strtol` with a `> 0`
requirement at parse time, a `> 0` guard in `should_split()`, and
`throw std::runtime_error` instead of `GGML_ABORT` in
`gguf_add_tensor`.

### L1–L11 — latent GGUF issues — documented
Unchecked arithmetic in `ggml.c` (latent); assert-instead-of-throw in
`load_hparams`; `gguf_get_arr_str` index trust; `st_blksize` trust +
`n`-skip underflow; string-array amplification; `check_tensors` off
by default; checkpoint filename backslash traversal on Windows;
ignored `snprintf` truncation; unchecked loader totals; UGM unaligned
read; 32-bit truncations. Recorded here as latent: each needs its own
line-level verification before a fix is written, and none is claimed
fixed by this repo. The general defence shipped here — bounds-check
before allocation, throw instead of abort, validate before use —
applies to all of them.

## 3. Server HTTP

### H1 — default unauthenticated + CORS `*` with credentials echoed — fixed (diff)
`common/common.h:679-682`: defaults `cors_origins = "*"`,
`cors_credentials = true`. `tools/server/server-http.cpp:347-350,440-442`:
with `*` the server echoes the request's own `Origin` back when
credentials are enabled.
**Fix:** `patches/08-server-defaults.diff` — default
`cors_origins = "localhost"`, `cors_credentials = false`; an explicit
`*` no longer echoes an arbitrary origin. Non-loopback binds without
`--api-key` should be refused — specified in HARDENING.md (the bind
check site was not verified line-by-line).

### H2 — `/tools` + MCP unauthenticated RCE on loopback; tools have no filesystem jail — specified
`tools/server/server.cpp:275-279`; `tools/server/server-tools.cpp:714-738,2072-2085`.
`tools_io_basic::resolve()` normalises `.`/`..` lexically but does not
jail paths to a root.
**Fix (specified):** require `--api-key` for `/tools` even on
loopback; jail `tools_io` to `--tools-root` (canonicalise + containment
check, as in conversion H2). No diff ships.

### H3 — `GET /props` leaks the llama-connect tunnel share code — fixed (diff)
`tools/server/server-context.cpp:5697-5698`:
`props["connect_code"] = params.server_connect_code;`
**Fix:** `patches/08-server-defaults.diff` — never return
`connect_code` in `/props` (and never log it).

### H4 — router `POST /models` triggers arbitrary HF downloads — specified
`tools/server/server-models.cpp:2368-2410`. The handler resolves the
download plan and starts the download for any `model` name in the
body. (Plan validation already exists — see corrections — but there is
no authorization or resource control.)
**Fix (specified):** API key + admin scope, model allow-list, disk
quota, concurrency cap. Same fix as CLI F5.

### M1 — CORS-proxy SSRF residual gaps — specified
Block metadata IPs even when `--allow-private-urls` is set; strip
`Authorization`/`Cookie` from forwarded headers; cap proxied response
size. The Python SSRF policy (`is_allowed_url`, metadata block
included) is the reference; the C++ proxy changes are specified.

### M2 — no request-size / rate limits; 100 MB bodies; 3600 s timeouts; unclamped `n_predict` — specified
Set a payload max size, clamp `n_predict` to `n_ctx`, shorten
timeouts. Reference caps: `cpp/include/llama_hardening.hpp`
(`valid_ctx_size`, `kMaxCtxSize`) and the Python 1 MiB / 16 MiB caps.
Server-side wiring is specified in HARDENING.md.

### M3 — no per-client isolation; predictable `X-Conversation-Id` / `id_slot` / `cmpl_id` — specified
Server-minted random (CSPRNG) tokens, per-caller ownership checks.
Specified; the ID-minting sites were not verified line-by-line.

### M4 — TLS silently downgrades if only one of ssl-key/cert is set; no HSTS — specified
Fail startup unless both or neither are set; send HSTS when TLS is on.
Specified.

### M5 — single shared API key, non-constant-time compare — fixed (helper) / specified (wiring)
**Fix (helper):** `cpp/include/llama_hardening.hpp::constant_time_equal`
(no early exit on mismatch), tested in `test_hardening.cpp`.
**Specified:** scoped keys (read vs admin), 401 rate limiting, and
replacing every `==` key comparison with the constant-time helper.

### M6 — GCP `/predict` fans out to 128 `std::async` threads — specified
Bounded thread pool, deterministic alias resolution. Specified.

### M7 — prompt-injection trust boundary — specified
The client controls system messages and tool outputs today.
Non-overridable server system prompt; human approval for write/shell
tools. Specified (policy + server-side enforcement, not a one-line
fix).

### L1–L6 — server latent issues — documented
OPTIONS preflight bypass; slot/media symlink escape; info disclosure
in `/props` / `/metrics` / exceptions; proxied `Set-Cookie` relay;
prompt logging; connect code in logs (the `/props` half is fixed by
H3; the logging half is specified — audit log statements for the
code). Recorded as latent.

## 4. CLI / templates / grammar

### F1 (CRITICAL) — `build_repetition` infinite recursion — fixed
`common/json-schema-to-grammar.cpp:18-45,1002-1003`. With a separator,
`build_repetition()` recursed once per item; for an unbounded array
schema (no `maxItems`, i.e. `max_items == INT_MAX`) an ordinary typed
array schema such as `{"type":"array","items":{"type":"integer"}}`
recursed until stack overflow. The bounded case was also O(n) deep.
**Fix:** `patches/01-json-schema-repetition.diff` (iterative
expansion; unbounded+separator becomes one `item (sep item)*` group;
`min`/`maxItems` clamped to 1,000,000) and the reference
implementation `cpp/include/llama_hardening.hpp::build_repetition`,
exercised by `cpp/tests/test_hardening.cpp` (including the exact
unbounded-separator case).

### F2 — Jinja `range()` unbounded array — fixed
`common/jinja/value.cpp:443-484`: `range()` pushed elements in a loop
with no cap.
**Fix:** `patches/02-jinja-limits.diff` + `safe_range_count()` —
count computed in `__int128`, capped at 100,000 elements, throw above
it. Tested in C++.

### F3 — Jinja string repetition `"x"*N` unbounded — fixed
`common/jinja/runtime.cpp:297-310`: appended in a loop with no size
check.
**Fix:** `patches/02-jinja-limits.diff` + `repeat_string_checked()` —
pre-check `repeat * size` against a 1 MiB output budget (in
`__int128`), refuse before appending. Tested in C++.

### F4 — server task queues unbounded — fixed (diff)
`tools/server/server-queue.cpp:28-80`: `queue_tasks` and
`queue_tasks_deferred` grow without bound; deferred tasks never
expire.
**Fix:** `patches/09-queue-limits.diff` — cap 1024 tasks / 256
deferred; `post()` returns -1 when full (HTTP layer must answer
429); `defer()` drops the oldest deferred task with a warning.
Deferred-task TTL enforcement on dequeue is specified in
HARDENING.md (the dequeue site was not verified line-by-line).

### F5 — router `POST /models` bypasses `models_max` — specified
Same as server H4 (`server-models.cpp:2368-2410`).

### F6 — CORS `*` + credentials default, no API key by default — fixed (diff)
Same as server H1 (`common/common.h:679-682`).

### F7 — `ensure_model_ready` has no load timeout, unbounded waiters — specified
`tools/server/server-models.cpp:1591-1705`. Absolute deadline + cap
on waiters. Specified.

### F8 — no prompt/context-size validation; negative `n_ctx` wraps — fixed (helper) / specified (wiring)
`common/arg.cpp:1631-1636`: `--ctx-size` assigns the value directly
(`params.n_ctx = value`), no range check.
**Fix (helper):** `valid_ctx_size()` in `llama_hardening.hpp`
(0 = loaded from model; otherwise 1..1 MiB). Wiring the check into
the arg handler is specified.

### F9 — `common_json::parse` has no nesting-depth limit — specified
`common/json.cpp:201-205`: `ordered_json::parse(text)` with no depth
limit. Add a depth limit (~128) and reject deeper documents.
Specified.

### F10 — `get_count` integer overflow throws an uncaught exception type — specified
`common/json-schema.cpp:38-47`: `value.get<int>()` on a JSON integer
that does not fit `int` throws; the check `value.get<int>() < 0` does
not protect it.
**Fix (specified):** `get<int64_t>` with an explicit range check,
catch `std::exception` around the conversion.

### F11 — object-rule generation quadratic in optional properties; no breadth caps — specified
`common/json-schema-to-grammar.cpp:747-830`. Cap properties / enum /
`anyOf` breadth and total grammar size (1 MiB,
`kMaxGrammarSize` in the header). Specified; the F1 `build_repetition`
cap is the shipped part of this.

### F12 — router children inherit the full env; preset reserved-arg gaps — specified
`tools/server/server-models.cpp:308-330`. Scrub secrets from
`child_env`; extend the reserved-argument list. Specified.

### F13 — `chat_template_kwargs` can shadow reserved Jinja vars — specified
`common/chat.cpp:1257-1265` region: `extra_context` /
`additional_context` are merged into the template input object with
no reserved-key blocklist (merge loops confirmed at
`common/chat.cpp:1257-1270` in the audit read).
**Fix (specified):** block-list reserved keys (`bos_token`,
`eos_token`, `tools`, `add_generation_prompt`, etc.) at merge time.

### F14 — system/user `config.ini` auto-applied before env/CLI — specified
`common/arg.cpp:744-775`: system (`/etc/llama.cpp/config.ini`) and
user (`~/.config/llama.cpp/config.ini`) files are applied
automatically. Add a `--no-config` flag. Specified.

### F15–F18 — documented
Task-id int wrap; `strftime_now` uses `localtime` (not thread-safe);
error messages echo client data; `read_file` has no size cap.
Recorded as latent; the `read_file` cap follows the same pattern as
`download_bytes_bounded` (Python reference) and `safe_read_string_len`
(C++ reference).

---

## Verification performed for this audit

- Every file:line above was read in the audit tree at commit
  `7258196bf3df9cd7d78e8a00111f5412cf8c55da` (the audit tree's
  `git log -1` confirms the commit).
- The `trust_remote_code` scanner in this repo was run against
  `conversion/` in the audit tree: it reports the 14 real code
  occurrences (the 15th grep hit is a comment).
- The patched `gguf_reader.py` was tested with a hand-built minimal
  GGUF file (valid parses; truncated/corrupt variants raise
  `ValueError`) — see `tests/test_llama_hardened.py`.
- All 10 C++ patches were verified with `git apply --check` and with a
  real `git apply` on a scratch copy of the upstream tree — see
  PATCHES.md. (GNU `patch` 2.7.6 rejects 2 of them despite byte-exact
  context; see PATCHES.md for the note.)
- No upstream code was executed at any point in this audit.
