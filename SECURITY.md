# Security policy

## Scope

This repository is a hardening overlay for upstream llama.cpp, not a
fork that runs a server or loads models. The code here validates
untrusted input (model files, weight maps, downloads, JSON schemas,
chat templates) and documents the upstream findings in AUDIT.md.

## Reporting a vulnerability

If you find a vulnerability **in this hardening work** (the helpers,
the patched reader, the patches, or the tests), do **not** open a
public GitHub issue. Report it privately to the repository maintainer
through the channel you normally use to reach them, with:

- what the issue is and where (file + line),
- a minimal reproduction (a crafted file, an input, a command),
- what you think the impact is.

You will get an acknowledgement, and the fix will be coordinated
before any public disclosure.

For vulnerabilities **in upstream llama.cpp itself**, report them to
the upstream project following its own SECURITY.md — do not report
upstream issues here. The upstream findings documented in AUDIT.md
are already public knowledge in the sense that they describe code
anyone can read in the upstream repository; this repo adds fixes and
mitigations for them, it does not disclose non-public upstream
vulnerabilities.

## What we will not do

- We will not accept changes that weaken a check, raise a cap, or
  re-enable `trust_remote_code`, unauthenticated server defaults, or
  unverified downloads "for convenience". Any such change needs a
  written justification and a compensating control.
- We will not accept test files containing real credentials, real
  model files, or real user data. Tests use hand-built fixtures only.
- We will not execute upstream code or load models as part of
  verification. Verification is read-only review plus the unit tests
  in this repo.

## Supported versions

This hardening targets upstream commit
`7258196bf3df9cd7d78e8a00111f5412cf8c55da`. If upstream moves, the
patches must be re-verified (see PATCHES.md) before use.
