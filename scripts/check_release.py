#!/usr/bin/env python3
"""Release gate: scan tracked files and current-branch history for risky assets.

This is a lightweight, deterministic guard to run locally and in CI before a
public release. It does not replace a real secret scanner, dependency audit or
manual review, but it catches the mistakes that matter most for this repo:
tracked keys/databases/logs, private signing tooling, personal thesis files and
non-UTF-8 scripts.

Usage:
    python scripts/check_release.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_FILES = [
    "LICENSE",
    "README.md",
    "CHANGELOG.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    ".gitignore",
    ".dockerignore",
    ".gitattributes",
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
]

TEXT_SUFFIXES = {
    ".py", ".md", ".txt", ".sh", ".bat", ".cmd", ".command", ".html", ".css",
    ".js", ".yml", ".yaml", ".toml", ".json", ".ini", ".cfg", ".csv", ".xml",
    ".example",
}
TEXT_NAMES = {
    "LICENSE", "Dockerfile", ".gitignore", ".dockerignore", ".gitattributes",
    ".editorconfig", "requirements.txt", "requirements-dev.txt", "start.sh",
}

FORBIDDEN_NAMES = {
    "admin_key.txt", "master_key.txt", "master_key_history.txt", "license.dat",
    "preview.html", "preview_real.html",
    "启动pg.bat", "停止pg.bat",
}
FORBIDDEN_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".db", ".db-shm", ".db-wal",
                      ".sqlite", ".sqlite3", ".log")
FORBIDDEN_PARTS = ("license_tool/", "certs/", "workspace/", "_work/")
FORBIDDEN_MARKERS = ("授权签发", "thesis", "template_2024")


def _git(git: str, *args: str, check: bool = True) -> bytes:
    result = subprocess.run(
        [git, *args], cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if check and result.returncode != 0:
        raise RuntimeError(result.stderr.decode("utf-8", "replace").strip())
    return result.stdout


def _forbidden_reason(path: str) -> str | None:
    lower = path.lower().replace("\\", "/")
    name = lower.rsplit("/", 1)[-1]
    if name in FORBIDDEN_NAMES:
        return "local secret/runtime/demo file"
    if name.startswith(".env.") and name != ".env.example":
        return "local env file"
    if name == ".env":
        return "local env file"
    if lower.endswith(FORBIDDEN_SUFFIXES):
        return "secret/database/log suffix"
    if any(part in lower for part in FORBIDDEN_PARTS):
        return "private/runtime directory"
    if any(marker in path for marker in FORBIDDEN_MARKERS):
        return "private academic/licensing material"
    return None


def _is_text(path: str) -> bool:
    p = Path(path)
    return p.suffix.lower() in TEXT_SUFFIXES or p.name in TEXT_NAMES


def main() -> int:
    git = shutil.which("git")
    if not git:
        print("ERROR: git executable not found on PATH; release audit needs a Git checkout.")
        return 2

    errors: list[str] = []
    try:
        tracked = [
            p for p in _git(git, "ls-files", "-z").decode("utf-8", "replace").split("\0") if p
        ]
    except RuntimeError as exc:
        print(f"ERROR: cannot read git index: {exc}")
        return 2

    for rel in REQUIRED_FILES:
        if not (ROOT / rel).is_file() or rel not in tracked:
            errors.append(f"missing tracked release file: {rel}")

    forbidden_index = [(p, _forbidden_reason(p)) for p in tracked if _forbidden_reason(p)]
    errors.extend(f"forbidden tracked path: {p} ({why})" for p, why in forbidden_index)

    try:
        history_out = _git(git, "log", "--format=", "--name-only", "HEAD").decode(
            "utf-8", "replace"
        )
    except RuntimeError as exc:
        errors.append(f"cannot inspect current branch history: {exc}")
        history_out = ""
    history_paths = sorted({
        line.strip() for line in history_out.splitlines()
        if line.strip() and not line.startswith(("commit ", "Author:", "Date:"))
    })
    for p in history_paths:
        why = _forbidden_reason(p)
        if why:
            errors.append(f"forbidden path in current branch history: {p} ({why})")

    for rel in tracked:
        if not _is_text(rel):
            continue
        p = ROOT / rel
        if not p.is_file():
            continue
        try:
            raw = p.read_bytes()
            raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"tracked text file is not valid UTF-8: {rel} ({exc})")
        except OSError as exc:
            errors.append(f"cannot read tracked text file: {rel} ({exc})")

    if errors:
        print(f"release check FAILED ({len(errors)} issue(s)):")
        for err in errors:
            print(" -", err)
        return 1

    print(f"[ok] tracked files: {len(tracked)}")
    print(f"[ok] required release files: {len(REQUIRED_FILES)}")
    print("[ok] no forbidden paths in git index")
    print(f"[ok] no forbidden paths in current branch history ({len(history_paths)} historical paths)")
    print("[ok] all tracked text files are valid UTF-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
