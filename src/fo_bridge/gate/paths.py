"""Traversal- and symlink-safe path resolution.

Rules enforced here:

* Every candidate is resolved with :func:`os.path.realpath` so that *all*
  symlinks in the path are collapsed before the containment check. A symlink
  inside an allowed root pointing at ``/etc`` is therefore rejected.
* The containment check uses :func:`pathlib.PurePath.is_relative_to`, not
  string prefix matching, so ``/Users/alice/secret2`` does not pass for the root
  ``/Users/alice/secret``.
* Writes additionally refuse to follow a symlink at the final path component.
"""

from __future__ import annotations

import os
from pathlib import Path

from .errors import NotFoundError, PathNotAllowedError, ValidationError


def _real(path: Path) -> Path:
    return Path(os.path.realpath(str(path)))


def resolve_within(
    raw: str | os.PathLike[str],
    roots: tuple[Path, ...],
    *,
    must_exist: bool = False,
    allow_root_itself: bool = True,
) -> Path:
    """Resolve ``raw`` and assert the result is inside one of ``roots``.

    Raises :class:`PathNotAllowedError` for traversal or symlink escapes and
    :class:`NotFoundError` when ``must_exist`` is set and the target is absent.
    """
    if raw is None or str(raw) == "":
        raise ValidationError("path must be a non-empty string")
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate

    if must_exist and not candidate.exists():
        raise NotFoundError(f"path does not exist: {candidate}")

    real = _real(candidate)

    for root in roots:
        real_root = _real(root)
        if real == real_root:
            if allow_root_itself:
                return real
            continue
        if real.is_relative_to(real_root):
            return real

    raise PathNotAllowedError(
        "path is outside the configured allowed roots",
        detail=(
            f"resolved {candidate} -> {real}; "
            f"allowed roots: {', '.join(str(_real(r)) for r in roots)}. "
            "Add the directory to allowed_roots (BPG_ALLOWED_ROOTS) to permit it."
        ),
    )


def ensure_no_trailing_symlink(path: Path) -> None:
    """Refuse to write through a symlink at ``path`` itself (TOCTOU mitigation)."""
    if path.is_symlink():
        raise PathNotAllowedError(
            "refusing to write through a symlink",
            detail=f"{path} is a symlink; write to its resolved target instead",
        )


def is_within_any(path: Path, roots: tuple[Path, ...]) -> bool:
    real = _real(path)
    return any(real.is_relative_to(_real(r)) for r in roots)
