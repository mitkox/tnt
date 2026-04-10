from __future__ import annotations

"""Repository introspection: file listing, text search, symbol extraction."""

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Iterable


TEXT_SUFFIXES = {
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".md",
    ".txt",
    ".json",
    ".y",
    ".l",
    ".sh",
    ".mk",
}


def git(args: list[str], repo_root: str | Path) -> str:
    """Execute a git command and return stdout."""
    completed = subprocess.run(
        ["git", *args],
        cwd=str(Path(repo_root).resolve()),
        check=True,
        text=True,
        capture_output=True,
    )
    return completed.stdout


def get_head(repo_root: str | Path) -> str:
    """Return the current HEAD commit hash."""
    return git(["rev-parse", "HEAD"], repo_root).strip()


def list_repo_files(repo_root: str | Path) -> list[str]:
    """List all files in the repository."""
    try:
        output = git(["ls-files"], repo_root)
        files = [line for line in output.splitlines() if line]
        if files:
            return files
    except subprocess.CalledProcessError:
        pass
    root = Path(repo_root).resolve()
    results: list[str] = []
    for target in root.rglob("*"):
        if not target.is_file():
            continue
        results.append(target.relative_to(root).as_posix())
    return sorted(results)


def is_text_path(path: str) -> bool:
    """Check if a path is likely a text file based on extension."""
    suffix = Path(path).suffix.lower()
    return suffix in TEXT_SUFFIXES or suffix == ""


def safe_read_text(path: str | Path) -> str:
    """Read text file with error replacement for invalid UTF-8."""
    return Path(path).read_text(encoding="utf-8", errors="replace")


def read_file_excerpt(path: str | Path, start_line: int = 1, max_lines: int = 200) -> str:
    """Read a file excerpt with line numbers."""
    lines = safe_read_text(path).splitlines()
    start = max(start_line - 1, 0)
    end = min(start + max_lines, len(lines))
    numbered = [
        f"{index + 1:6d}: {line}"
        for index, line in enumerate(lines[start:end], start=start)
    ]
    return "\n".join(numbered)


def search_text(repo_root: str | Path, pattern: str, max_results: int = 20) -> list[dict[str, str | int]]:
    """Search for a regex pattern across text files in the repository."""
    regex = re.compile(pattern)
    results: list[dict[str, str | int]] = []
    for rel_path in list_repo_files(repo_root):
        if not is_text_path(rel_path):
            continue
        abs_path = Path(repo_root) / rel_path
        try:
            for line_number, line in enumerate(safe_read_text(abs_path).splitlines(), start=1):
                if regex.search(line):
                    results.append(
                        {
                            "path": rel_path,
                            "line": line_number,
                            "text": line[:240],
                        }
                    )
                    if len(results) >= max_results:
                        return results
        except OSError:
            continue
    return results


def list_nearby_files(repo_root: str | Path, seed_file: str, max_results: int = 8) -> list[str]:
    """List files nearby a seed file (same directory or same basename)."""
    seed_path = Path(seed_file)
    directory = seed_path.parent
    basename = seed_path.stem
    results: list[str] = []
    for rel_path in list_repo_files(repo_root):
        rel = Path(rel_path)
        if rel == seed_path:
            continue
        if rel.parent == directory:
            results.append(rel_path)
        elif rel.stem == basename:
            results.append(rel_path)
        if len(results) >= max_results:
            break
    return results


def extract_symbols(path: str | Path, max_results: int = 50) -> list[str]:
    """Extract C-style function names from a source file."""
    text = safe_read_text(path)
    matches = re.finditer(
        r"^[A-Za-z_][A-Za-z0-9_\s\*]*\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*\{",
        text,
        flags=re.MULTILINE,
    )
    results: list[str] = []
    for match in matches:
        results.append(match.group(1))
        if len(results) >= max_results:
            break
    return results


def git_blame(path: str | Path, repo_root: str | Path, start_line: int = 1, end_line: int | None = None) -> str:
    """Return git blame output for a file range."""
    rel_path = str(Path(path).as_posix())
    if end_line is None:
        end_line = start_line
    try:
        return git(
            ["blame", f"-L{start_line},{end_line}", "--line-porcelain", rel_path],
            repo_root,
        )
    except subprocess.CalledProcessError as exc:
        return exc.stdout + exc.stderr


def manifest_repo(repo_root: str | Path) -> list[dict[str, object]]:
    """Generate a manifest of all files in the repository."""
    items: list[dict[str, object]] = []
    for rel_path in list_repo_files(repo_root):
        abs_path = Path(repo_root) / rel_path
        try:
            stat = abs_path.stat()
        except OSError:
            continue
        items.append(
            {
                "path": rel_path,
                "size": stat.st_size,
                "suffix": abs_path.suffix.lower(),
                "is_text": is_text_path(rel_path),
            }
        )
    return items


def helper_tool_sources(repo_root: str | Path) -> dict[str, dict[str, str]]:
    """Generate source code for helper tools to inject into isolated environments."""
    root = str(Path(repo_root).resolve())
    read_file_src = f"""
def read_file(path, start_line=1, max_lines=200):
    from pathlib import Path
    repo_root = Path({root!r})
    target = (repo_root / path).resolve()
    if repo_root not in target.parents and target != repo_root:
        raise ValueError("path escapes repo root")
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    start = max(int(start_line) - 1, 0)
    end = min(start + int(max_lines), len(lines))
    return "\\n".join(f"{{idx + 1:6d}}: {{line}}" for idx, line in enumerate(lines[start:end], start=start))
"""
    search_text_src = f"""
def search_text(pattern, max_results=20):
    import re
    from pathlib import Path
    repo_root = Path({root!r})
    regex = re.compile(pattern)
    results = []
    for target in repo_root.rglob("*"):
        if not target.is_file():
            continue
        try:
            text = target.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line_number, line in enumerate(text.splitlines(), start=1):
            if regex.search(line):
                results.append({{"path": str(target.relative_to(repo_root)), "line": line_number, "text": line[:240]}})
                if len(results) >= int(max_results):
                    return results
    return results
"""
    list_nearby_src = f"""
def list_nearby_files(seed_file, max_results=8):
    from pathlib import Path
    repo_root = Path({root!r})
    seed = Path(seed_file)
    directory = seed.parent
    basename = seed.stem
    results = []
    for target in repo_root.rglob("*"):
        if not target.is_file():
            continue
        rel = target.relative_to(repo_root)
        if rel == seed:
            continue
        if rel.parent == directory or rel.stem == basename:
            results.append(str(rel))
        if len(results) >= int(max_results):
            break
    return results
"""
    extract_symbols_src = f"""
def extract_symbols(path, max_results=50):
    import re
    from pathlib import Path
    repo_root = Path({root!r})
    target = (repo_root / path).resolve()
    text = target.read_text(encoding="utf-8", errors="replace")
    matches = re.finditer(r"^[A-Za-z_][A-Za-z0-9_\\s\\*]*\\b([A-Za-z_][A-Za-z0-9_]*)\\s*\\([^;]*\\)\\s*\\{{", text, flags=re.MULTILINE)
    results = []
    for match in matches:
        results.append(match.group(1))
        if len(results) >= int(max_results):
            break
    return results
"""
    git_blame_src = """
def git_blame(path, start_line=1, end_line=None):
    return "git blame unavailable inside isolated helper context"
"""
    return {
        "read_file": {
            "tool": read_file_src.strip(),
            "description": "Read a repo-relative file excerpt with line numbers.",
        },
        "search_text": {
            "tool": search_text_src.strip(),
            "description": "Search text across the repo and return path, line, and a short excerpt.",
        },
        "list_nearby_files": {
            "tool": list_nearby_src.strip(),
            "description": "List files near the current seed file to widen analysis safely.",
        },
        "extract_symbols": {
            "tool": extract_symbols_src.strip(),
            "description": "Extract likely C-style function symbols from a repo-relative file.",
        },
        "git_blame": {
            "tool": git_blame_src.strip(),
            "description": "Return blame information when available. In isolated mode this returns a placeholder.",
        },
    }


def helper_tool_functions(repo_root: str | Path) -> dict[str, dict[str, object]]:
    """Generate callable helper tool functions for local execution."""
    root = Path(repo_root).resolve()

    def _read_file(path: str, start_line: int = 1, max_lines: int = 200) -> str:
        return read_file_excerpt(root / path, start_line=start_line, max_lines=max_lines)

    def _search_text(pattern: str, max_results: int = 20) -> list[dict[str, str | int]]:
        return search_text(root, pattern, max_results=max_results)

    def _list_nearby(seed_file: str, max_results: int = 8) -> list[str]:
        return list_nearby_files(root, seed_file, max_results=max_results)

    def _extract_symbols(path: str, max_results: int = 50) -> list[str]:
        return extract_symbols(root / path, max_results=max_results)

    def _git_blame(path: str, start_line: int = 1, end_line: int | None = None) -> str:
        return git_blame(path, root, start_line=start_line, end_line=end_line)

    return {
        "read_file": {
            "tool": _read_file,
            "description": "Read a repo-relative file excerpt with line numbers.",
        },
        "search_text": {
            "tool": _search_text,
            "description": "Search text across the repo and return path, line, and a short excerpt.",
        },
        "list_nearby_files": {
            "tool": _list_nearby,
            "description": "List files near the current seed file to widen analysis safely.",
        },
        "extract_symbols": {
            "tool": _extract_symbols,
            "description": "Extract likely C-style function symbols from a repo-relative file.",
        },
        "git_blame": {
            "tool": _git_blame,
            "description": "Return git blame output for a repo-relative file range.",
        },
    }
