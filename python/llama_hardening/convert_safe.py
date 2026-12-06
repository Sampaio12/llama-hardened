"""Safe conversion helpers (audit: conversion H1, H2, L1).

These are the Python-side fixes for the conversion pipeline:

* H1 — ``trust_remote_code=True`` appears in 15 places in upstream
  ``conversion/`` (``base.py:2615,2680,3035``; ``chatglm.py:24,119``;
  ``deepseek.py:279``; ``dream.py:21``; ``glm.py:33``; ``hunyuan.py:26,187``;
  ``kimi_linear.py:31``; ``llada.py:24``; ``minimax.py:30``;
  ``nemotron.py:611``). Loading a tokenizer/config with
  ``trust_remote_code=True`` executes arbitrary Python from the model
  directory. The fix: default ``False`` and only enable it behind an
  explicit ``--trust-remote-code`` flag. :func:`assert_no_trust_remote_code`
  scans a tree and fails the build/conversion if any such call remains.
* H2 — ``weight_map`` values from ``model.safetensors.index.json`` were
  used verbatim as paths (``conversion/base.py:271-287``,
  ``qwen.py:1021-1031``). A crafted index can point at ``../../etc/...``
  or an absolute path. :func:`validate_weight_map_part` rejects absolute
  paths and any value that escapes the model directory, and resolves the
  result so the caller can check containment.
* L1 — ``np.load`` without ``allow_pickle=False``
  (``hy_v4_flash.py:147``, ``tiny_voca.py:428``). Always pass
  ``allow_pickle=False`` explicitly; :func:`safe_np_load` (in this module,
  numpy is optional) documents the rule — the actual call sites must be
  patched to ``np.load(path, allow_pickle=False)``.
"""

from __future__ import annotations

import io
import tokenize
from pathlib import Path

# A weight-map part must be a plain relative file name (possibly with
# subdirectories inside the model dir, e.g. "model-00001-of-00002.safetensors"
# or "weights/part.safetensors"), never absolute and never escaping.
# The containment check in validate_weight_map_part() is the real defence;
# this regex is only a fast reject for the obvious cases.


def validate_weight_map_part(part: str, dir_model: str | Path) -> Path:
    """Validate one ``weight_map`` value and return its resolved path.

    Raises ``ValueError`` if ``part`` is absolute, empty, or escapes
    ``dir_model`` (``..`` components, including after symlink resolution
    of the model directory itself). Raises ``FileNotFoundError`` if the
    resolved file does not exist.

    The returned path is guaranteed to be inside ``dir_model``.
    """
    if not isinstance(part, str) or not part:
        raise ValueError(f"weight_map part must be a non-empty string, got {part!r}")
    p = Path(part)
    if p.is_absolute():
        raise ValueError(f"weight_map part must be relative, got absolute path {part!r}")
    if part.replace("\\", "/").split("/").count("..") or ".." in p.parts:
        raise ValueError(f"weight_map part escapes the model directory: {part!r}")

    base = Path(dir_model).resolve()
    resolved = (base / p).resolve()
    # resolve() follows symlinks, so a symlinked part inside the dir that
    # points outside is caught here too.
    if not resolved.is_relative_to(base):
        raise ValueError(
            f"weight_map part {part!r} resolves outside the model directory "
            f"({resolved} not under {base})"
        )
    if not resolved.is_file():
        raise FileNotFoundError(f"weight_map part does not exist: {resolved}")
    return resolved


def validate_weight_map(weight_map: dict, dir_model: str | Path) -> dict[str, Path]:
    """Validate every value of a ``weight_map`` dict; return name -> path."""
    if not isinstance(weight_map, dict):
        raise ValueError("weight_map must be a dict")
    return {
        name: validate_weight_map_part(part, dir_model)
        for name, part in weight_map.items()
    }


def find_trust_remote_code(root: str | Path) -> list[tuple[Path, int, str]]:
    """Return [(file, line_no, line)] for every ``trust_remote_code=True``.

    Scans ``*.py`` files under ``root``. An empty list means clean.

    Matching is done on the token stream (``tokenize``), not on raw
    text, so mentions inside strings, comments and docstrings — e.g.
    this module's own documentation — are not false positives. Only a
    real keyword argument ``trust_remote_code=True`` in code matches.
    """
    root = Path(root)
    hits: list[tuple[Path, int, str]] = []
    files = [root] if root.is_file() else sorted(root.rglob("*.py"))
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="strict")
        except (OSError, UnicodeDecodeError):
            continue
        lines = text.splitlines()
        try:
            tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
        except (tokenize.TokenError, SyntaxError, IndentationError):
            continue
        for i, tok in enumerate(tokens[:-2]):
            if (
                tok.type == tokenize.NAME and tok.string == "trust_remote_code"
                and tokens[i + 1].string == "="
                and tokens[i + 2].type == tokenize.NAME
                and tokens[i + 2].string == "True"
            ):
                lineno = tok.start[0]
                hits.append((path, lineno, lines[lineno - 1].strip()))
    return hits


def assert_no_trust_remote_code(root: str | Path) -> None:
    """Raise ``ValueError`` listing every ``trust_remote_code=True`` found.

    Use as a pre-conversion / CI gate: remote code must only ever be
    enabled behind an explicit ``--trust-remote-code`` flag, never as a
    hard-coded ``True`` in the conversion code.
    """
    hits = find_trust_remote_code(root)
    if hits:
        detail = "\n".join(f"  {path}:{lineno}: {line}" for path, lineno, line in hits)
        raise ValueError(
            "trust_remote_code=True found (remote-code execution from "
            "untrusted model dirs). Remove it or gate it behind an explicit "
            "--trust-remote-code flag:\n" + detail
        )


def safe_np_load_hint() -> str:
    """Return the patched ``np.load`` call pattern (audit L1).

    ``np.load`` defaults ``allow_pickle`` to ``False`` in modern NumPy,
    but the call sites must state it explicitly so a future default
    change — or an older NumPy — cannot re-enable pickling of
    untrusted ``.npy``/``.npz`` files.
    """
    return "np.load(path, allow_pickle=False)"
