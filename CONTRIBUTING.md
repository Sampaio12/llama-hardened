# Contributing

## Ground rules

1. **Credit upstream.** This project hardens
   [ggml-org/llama.cpp](https://github.com/ggml-org/llama.cpp)
   (MIT, © 2023-2026 The ggml authors). Do not present upstream code
   as your own, and do not copy the whole upstream tree — only patched
   files, patches, docs, and tests belong here.
2. **No upstream execution.** Do not execute upstream code, load
   models, or run a server as part of a contribution. Verification is
   read-only review plus the unit tests in this repo.
3. **No secrets, no real data.** No credentials, keys, tokens, real
   model files, or real user data — in code, tests, fixtures, or
   commit messages. Tests use hand-built fixtures only.
4. **Every fix cites evidence.** A patch or helper must reference the
   AUDIT.md finding and the upstream file:line it changes. If you
   could not verify the surrounding code line-by-line, say so in
   PATCHES.md/HARDENING.md instead of claiming the diff applies.
5. **Throw, don't abort; validate before use; fail closed.** See
   HARDENING.md principles.

## Workflow

- Pick a finding from AUDIT.md (or add one with file:line evidence).
- Implement the smallest fix that addresses it; add or extend a test
  that fails before the fix and passes after.
- For C++ diffs: verify with `git apply --check` against an upstream
  checkout at the audited commit, and note the result in PATCHES.md.
  Every hunk must end with at least one unchanged context line.
- For Python: stdlib only, no new dependencies.
- Run the full checks before submitting:

```bash
python3 -m unittest discover -s tests -v
g++ -std=c++17 -Wall -Wextra -I cpp/include cpp/tests/test_hardening.cpp -o /tmp/test_hardening && /tmp/test_hardening
```

## What not to contribute

- Changes that weaken a check, raise a cap, or re-enable
  `trust_remote_code` or unverified downloads without a written
  justification and a compensating control (see SECURITY.md).
- Whole-tree copies of upstream, binaries (`.so`, `.pyc`), or
  `__pycache__` directories.
