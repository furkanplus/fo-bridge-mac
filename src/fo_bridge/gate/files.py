"""Bounded file tools confined to ``config.allowed_roots``.

Every entry point resolves the path through :func:`resolve_within`, which
collapses symlinks with ``realpath`` *before* checking containment — that is what
stops a symlink planted inside an allowed root from reaching ``/etc`` or
``~/.ssh``. Writes are atomic (temp file in the same directory, then
``os.replace``) so a crash cannot leave a half-written file.
"""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path
from typing import Any

from .config import Config
from .errors import NotFoundError, PathNotAllowedError, ValidationError
from .paths import ensure_no_trailing_symlink, is_within_any, resolve_within


def _read(path: Path, max_bytes: int, offset: int, encoding: str | None) -> dict[str, Any]:
    size = path.stat().st_size
    with path.open("rb") as handle:
        handle.seek(offset)
        raw = handle.read(max_bytes + 1)
    clipped = raw[:max_bytes]
    if encoding == "none":
        text = ""
        result: dict[str, Any] = {"content_bytes": len(clipped), "encoding": "none"}
    else:
        text = clipped.decode(encoding or "utf-8", errors="replace")
        result = {"content": text, "encoding": encoding or "utf-8"}
    result.update(
        {
            "path": str(path),
            "size": size,
            "offset": offset,
            "returned_bytes": len(clipped),
            "truncated": len(clipped) < min(size - offset, max_bytes)
            or offset + len(clipped) < size,
            "next_offset": offset + len(clipped),
        }
    )
    return result


def read_file(
    config: Config,
    path: str,
    *,
    max_bytes: int | None = None,
    offset: int = 0,
    encoding: str = "utf-8",
) -> dict[str, Any]:
    limit = min(max_bytes or config.max_read_bytes, config.max_read_bytes)
    if limit <= 0:
        raise ValidationError("max_bytes must be > 0")
    if offset < 0:
        raise ValidationError("offset must be >= 0")
    target = resolve_within(path, config.allowed_roots, must_exist=True)
    if target.is_dir():
        raise ValidationError(f"{target} is a directory; use list_directory")
    return _read(target, limit, offset, encoding)


def _atomic_write(target: Path, data: bytes) -> None:
    ensure_no_trailing_symlink(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if target.exists():
            os.chmod(tmp, target.stat().st_mode & 0o777)
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def write_file(
    config: Config,
    path: str,
    content: str,
    *,
    append: bool = False,
    create_parents: bool = True,
    encoding: str = "utf-8",
) -> dict[str, Any]:
    data = content.encode(encoding)
    # The parent must exist inside an allowed root; the file itself may be new.
    target = resolve_within(path, config.allowed_roots, must_exist=False)
    if target.is_dir():
        raise ValidationError(f"{target} is a directory")
    parent = target.parent
    if parent.exists() and not parent.is_dir():
        raise ValidationError(f"parent is not a directory: {parent}")
    if not parent.exists():
        if not create_parents:
            raise NotFoundError(f"parent directory does not exist: {parent}")
        # Re-check containment of the topmost ancestor we are about to create, so
        # create_parents can never be used to build a directory outside the roots.
        missing = parent
        while not missing.exists() and missing != missing.parent:
            missing = missing.parent
        if not is_within_any(missing, config.allowed_roots):
            raise PathNotAllowedError(
                "creating parent directories would leave the allowed roots",
                detail=f"{missing} is outside {', '.join(str(r) for r in config.allowed_roots)}",
            )
        parent.mkdir(parents=True, exist_ok=True)
    ensure_no_trailing_symlink(target)

    if append:
        with target.open("ab") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        action = "appended"
    else:
        _atomic_write(target, data)
        action = "written"
    return {"path": str(target), "action": action, "bytes": len(data)}


def search_files(
    config: Config,
    pattern: str,
    *,
    root: str | None = None,
    glob: str | None = None,
    max_results: int | None = None,
    case_sensitive: bool = False,
    regex: bool = False,
) -> dict[str, Any]:
    limit = min(max_results or config.max_search_results, config.max_search_results)
    base = resolve_within(root, config.allowed_roots, must_exist=True) if root else None
    bases = [base] if base else list(config.allowed_roots)

    matcher = re.compile(pattern if regex else re.escape(pattern), 0 if case_sensitive else re.I)
    name_filter = glob
    matches: list[dict[str, Any]] = []
    skipped_binary = 0
    skipped_outside = 0
    scanned = 0
    root_set = config.allowed_roots

    for base_dir in bases:
        for dirpath, dirnames, filenames in os.walk(base_dir, followlinks=False):
            dirnames[:] = [d for d in dirnames if not d.startswith(".")]
            for filename in filenames:
                if len(matches) >= limit:
                    break
                candidate = Path(dirpath) / filename
                if name_filter and not fnmatch.fnmatch(filename, name_filter):
                    continue
                # followlinks=False stops directory symlinks being descended, but a
                # *file* symlink is still handed to us by os.walk and read_text would
                # follow it. Re-check containment after resolution for every entry.
                if not is_within_any(candidate, root_set):
                    skipped_outside += 1
                    continue
                scanned += 1
                try:
                    text = candidate.read_text("utf-8", errors="strict")
                except (OSError, UnicodeDecodeError):
                    skipped_binary += 1
                    continue
                for lineno, line in enumerate(text.splitlines(), start=1):
                    if matcher.search(line):
                        matches.append({"path": str(candidate), "line": lineno, "text": line[:500]})
                        if len(matches) >= limit:
                            break
            if len(matches) >= limit:
                break
        if len(matches) >= limit:
            break

    return {
        "matches": matches,
        "match_count": len(matches),
        "limit": limit,
        "truncated": len(matches) >= limit,
        "files_scanned": scanned,
        "skipped_non_utf8": skipped_binary,
        "skipped_outside_allowed_roots": skipped_outside,
        "roots": [str(b) for b in bases],
    }


def list_directory(
    config: Config,
    path: str,
    *,
    recursive: bool = False,
    include_hidden: bool = False,
    limit: int = 500,
    offset: int = 0,
) -> dict[str, Any]:
    if limit <= 0 or limit > 5000:
        raise ValidationError("limit must be between 1 and 5000")
    if offset < 0:
        raise ValidationError("offset must be >= 0")
    target = resolve_within(path, config.allowed_roots, must_exist=True)
    if not target.is_dir():
        raise NotFoundError(f"not a directory: {target}")

    entries: list[dict[str, Any]] = []
    total = 0
    # Scan one entry past the requested window so has_more/total are truthful even
    # though we stop collecting early.
    iterator = target.rglob("*") if recursive else target.iterdir()
    for entry in iterator:
        name = entry.name
        if not include_hidden and name.startswith("."):
            continue
        total += 1
        if len(entries) >= offset + limit:
            continue
        try:
            stat = entry.stat()
        except OSError:
            continue
        entries.append(
            {
                "name": name,
                "path": str(entry),
                "type": "dir" if entry.is_dir() else ("symlink" if entry.is_symlink() else "file"),
                "size": stat.st_size,
                "mtime": stat.st_mtime,
            }
        )
    entries.sort(key=lambda e: (e["type"] != "dir", e["name"]))
    page = entries[offset : offset + limit]
    return {
        "path": str(target),
        "entries": page,
        "count": len(page),
        "offset": offset,
        "limit": limit,
        "has_more": offset + limit < total,
        "total": total,
    }


def stat_path(config: Config, path: str) -> dict[str, Any]:
    target = resolve_within(path, config.allowed_roots, must_exist=True)
    stat = target.stat()
    return {
        "path": str(target),
        "is_dir": target.is_dir(),
        "is_symlink": target.is_symlink(),
        "size": stat.st_size,
        "mode": oct(stat.st_mode & 0o777),
        "mtime": stat.st_mtime,
    }
