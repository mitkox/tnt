"""Tests for security_harness.llm JSON extraction."""

from __future__ import annotations

import pytest

from security_harness.llm import extract_json_object


class TestExtractJsonObject:
    def test_plain_json(self) -> None:
        result = extract_json_object('{"candidates": []}')
        assert result == {"candidates": []}

    def test_fenced_json(self) -> None:
        text = "Here is the result:\n```json\n{\"candidates\": []}\n```\nDone."
        result = extract_json_object(text)
        assert result == {"candidates": []}

    def test_json_with_surrounding_text(self) -> None:
        text = "Analysis complete. {\"candidates\": [{\"summary\": \"test\"}]} End of output."
        result = extract_json_object(text)
        assert "candidates" in result

    def test_trailing_comma(self) -> None:
        text = '{"candidates": [{"summary": "test",}],}'
        # Should handle trailing commas gracefully
        result = extract_json_object(text)
        assert "candidates" in result

    def test_no_json_raises(self) -> None:
        with pytest.raises(ValueError, match="no json object found"):
            extract_json_object("This is just plain text with no JSON at all.")

    def test_empty_string_raises(self) -> None:
        with pytest.raises(ValueError, match="no json object found"):
            extract_json_object("")

    def test_nested_braces(self) -> None:
        text = '{"candidates": [{"evidence": [{"path": "foo.c", "line": 1}]}]}'
        result = extract_json_object(text)
        assert len(result["candidates"]) == 1
        assert result["candidates"][0]["evidence"][0]["path"] == "foo.c"
