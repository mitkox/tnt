import subprocess
from pathlib import Path

from security_harness.models import PublicCase
from security_harness.paths import ensure_runtime_dirs, resolve_runtime_root
from security_harness.verifier import verify_public_case


def test_verify_public_case_against_synthetic_repo(tmp_path: Path) -> None:
    repo_root = tmp_path / "fixture-repo"
    repo_root.mkdir()
    parser_path = repo_root / "parser.c"
    parser_path.write_text(
        '#include <string.h>\n\nint parse_payload(const char *input)\n{\n\tchar buf[16];\n\n\tstrcpy(buf, input);\n\treturn (int)buf[0];\n}\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=repo_root, check=True, capture_output=True, text=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=repo_root, check=True, capture_output=True, text=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo_root, check=True, capture_output=True, text=True)
    subprocess.run(["git", "add", "parser.c"], cwd=repo_root, check=True, capture_output=True, text=True)
    subprocess.run(["git", "commit", "-m", "vulnerable parser"], cwd=repo_root, check=True, capture_output=True, text=True)
    vulnerable_parent = (
        subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo_root, check=True, capture_output=True, text=True)
        .stdout.strip()
    )
    parser_path.write_text(
        '#include <string.h>\n\nint parse_payload(const char *input)\n{\n\tchar buf[16];\n\n\tif (strlen(input) >= sizeof(buf))\n\t\treturn -1;\n\tstrcpy(buf, input);\n\treturn (int)buf[0];\n}\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "parser.c"], cwd=repo_root, check=True, capture_output=True, text=True)
    subprocess.run(["git", "commit", "-m", "add bounds check"], cwd=repo_root, check=True, capture_output=True, text=True)
    fix_commit = (
        subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo_root, check=True, capture_output=True, text=True)
        .stdout.strip()
    )
    runtime_root = resolve_runtime_root(repo_root)
    dirs = ensure_runtime_dirs(runtime_root)
    case = PublicCase(
        case_id="synthetic-parser-bounds-check",
        title="Synthetic published parser bounds check fix",
        advisory_url="https://example.invalid/synthetic-parser-bounds-check",
        fix_commit=fix_commit,
        vulnerable_parent=vulnerable_parent,
        paths=["parser.c"],
        replay_steps=[
            {
                "type": "assert_regex_absent",
                "path": "parser.c",
                "pattern": "if \\(strlen\\(input\\) >= sizeof\\(buf\\)\\)",
            },
            {
                "type": "assert_fix_contains",
                "path": "parser.c",
                "pattern": "if \\(strlen\\(input\\) >= sizeof\\(buf\\)\\)",
            },
        ],
        expected_oracle="The vulnerable parent lacks the published bounds check and the fixing commit adds it.",
    )
    payload = verify_public_case(repo_root, case, dirs["worktrees"])
    assert payload["decision"] == "public_case_reproducible"
    assert Path(payload["worktree"]).exists()
