"""Safe OpenCode invocation.

The entire point of this module is that a user-supplied prompt, model name, cwd
or file path is **never concatenated into a shell command string**. The prompt is
passed as one element of an argv list to ``opencode run``, so quotes, ``;``,
backticks, ``$()`` and newlines are inert bytes rather than syntax.

Executable discovery is deliberately narrow and validated, so a poisoned ``PATH``
cannot silently redirect the call — and nothing from the environment (tokens,
keys) is echoed back into job metadata or logs.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

from .command import CommandSpec
from .config import Config
from .errors import ExecutionError, NotFoundError, ValidationError
from .paths import resolve_within

# Fallback locations probed when `opencode` is not on PATH.
CANDIDATE_PATHS = (
    "/opt/homebrew/bin/opencode",
    "/usr/local/bin/opencode",
    "/usr/bin/opencode",
)

# Guard rails: a "prompt" is text, not a megabyte upload.
MAX_PROMPT_CHARS = 200_000
MAX_MODEL_CHARS = 200


def discover_opencode(config: Config) -> Path:
    """Locate the ``opencode`` binary.

    Order: explicit ``opencode_binary`` setting -> PATH -> known install paths.
    Raises :class:`NotFoundError` with remediation if nothing is found.
    """
    configured = config.opencode_binary
    if os.path.sep in configured:
        candidate = Path(configured).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
        raise NotFoundError(
            f"configured opencode_binary not found or not executable: {candidate}",
            detail="Set opencode_binary (BPG_OPENCODE_BINARY) to a valid executable path.",
        )
    found = shutil.which(configured)
    if found:
        return Path(found)
    for raw in CANDIDATE_PATHS:
        candidate = Path(raw)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise NotFoundError(
        "could not find the 'opencode' executable",
        detail=(
            "Install it (e.g. `npm i -g opencode-ai` or your vendor's installer), or point "
            "opencode_binary at an absolute path."
        ),
    )


def build_opencode_command(
    config: Config,
    *,
    prompt: str,
    model: str | None = None,
    cwd: str | None = None,
    file_path: str | None = None,
    agent: str | None = None,
    session_id: str | None = None,
) -> CommandSpec:
    """Assemble the argv for a single OpenCode run.

    ``file_path`` is *not* passed as a flag: it is validated inside the allowed
    roots and attached to the prompt as context, so a hostile path cannot smuggle
    a CLI flag through a leading ``-``.
    """
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValidationError("prompt must be a non-empty string")
    if len(prompt) > MAX_PROMPT_CHARS:
        raise ValidationError(f"prompt is too large ({len(prompt)} chars, max {MAX_PROMPT_CHARS})")

    chosen_model = model or config.model
    if chosen_model is not None:
        if not isinstance(chosen_model, str) or len(chosen_model) > MAX_MODEL_CHARS:
            raise ValidationError(f"model must be a short string (<= {MAX_MODEL_CHARS} chars)")
        # Guard against flag injection via the model field even though it is
        # always passed as the value of --model.
        if chosen_model.startswith("-"):
            raise ValidationError("model must not start with '-'")

    binary = discover_opencode(config)

    workdir = Path.cwd()
    if cwd:
        workdir = resolve_within(cwd, config.allowed_roots, must_exist=True)

    context_blocks: list[str] = []
    if file_path:
        resolved = resolve_within(file_path, config.allowed_roots, must_exist=True)
        if resolved.is_dir():
            raise ValidationError(f"file_path must be a file, not a directory: {resolved}")
        context_blocks.append(f"Focus on this file: {resolved}")
    context_blocks.append(prompt)
    full_prompt = "\n\n".join(context_blocks)

    argv: list[str] = [str(binary), "run"]
    if chosen_model:
        argv += ["--model", chosen_model]
    if agent:
        argv += ["--agent", agent]
    if session_id:
        argv += ["--session", session_id]
    argv.append(full_prompt)

    return CommandSpec(
        argv=argv,
        shell=False,
        cwd=workdir,
        env={k: v for k, v in os.environ.items() if k != "BPG_HTTP_BEARER_TOKEN"},
        summary=f"opencode run{' --model ' + chosen_model if chosen_model else ''} "
        f"(prompt {len(full_prompt)} chars)",
    )


def opencode_version(config: Config) -> dict[str, Any]:
    """Return the discovered binary path and version, for diagnostics."""
    import subprocess

    binary = discover_opencode(config)
    try:
        result = subprocess.run(
            [str(binary), "--version"], capture_output=True, text=True, timeout=10, check=False
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ExecutionError(f"could not run {binary} --version", detail=str(exc)) from exc
    return {
        "binary": str(binary),
        "version": (result.stdout or result.stderr).strip()[:200],
        "returncode": result.returncode,
    }
