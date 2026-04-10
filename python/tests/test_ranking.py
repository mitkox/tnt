from pathlib import Path

from security_harness.ranking import rank_files


def test_rank_files_prefers_parser_fixture() -> None:
    repo_root = Path(__file__).parent / "fixtures" / "seeded-repo"
    items = rank_files(repo_root, endpoint=None, limit=5)
    assert items
    assert items[0]["path"] == "parser.c"
    assert items[0]["score"] >= items[1]["score"]


def test_rank_files_respects_focus_paths() -> None:
    repo_root = Path(__file__).parent / "fixtures" / "seeded-repo"
    items = rank_files(repo_root, endpoint=None, limit=5, focus_paths=["util.c"])
    assert [item["path"] for item in items] == ["util.c"]
