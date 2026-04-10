from __future__ import annotations

"""OpenAI-compatible chat completion client for local LLM endpoints."""

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any


DEFAULT_TIMEOUT = 30


@dataclass(slots=True)
class ChatCompletionResult:
    text: str
    usage: dict[str, Any]
    raw: dict[str, Any]


def post_chat_completion(
    *,
    endpoint: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    temperature: float = 0.0,
    timeout: int = DEFAULT_TIMEOUT,
) -> ChatCompletionResult:
    """Post a chat completion request to an OpenAI-compatible endpoint."""
    payload = {
        "model": model,
        "temperature": temperature,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    request = urllib.request.Request(
        f"{endpoint.rstrip('/')}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {os.getenv('OPENAI_API_KEY', 'local')}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
        raise RuntimeError(f"chat completion request failed: {exc}") from exc
    choices = raw.get("choices", [])
    if not choices:
        raise RuntimeError("chat completion response did not contain choices")
    message = choices[0].get("message", {})
    content = message.get("content", "")
    return ChatCompletionResult(
        text=content,
        usage=raw.get("usage", {}),
        raw=raw,
    )


def maybe_rank_with_model(
    *,
    endpoint: str,
    model: str,
    items: list[dict[str, Any]],
    timeout: int = 20,
) -> dict[str, int]:
    """Optionally refine file rankings using a language model."""
    if not items:
        return {}
    system_prompt = (
        "You are ranking source files for defensive security review. "
        "Return JSON only: {\"scores\": [{\"path\": str, \"score\": 1-5}]}. "
        "Prefer parsers, protocol handlers, allocators, pointer arithmetic, "
        "privilege boundaries, kernel or daemon entry points. "
        "Do not discuss exploits."
    )
    user_prompt = json.dumps({"items": items}, indent=2)
    result = post_chat_completion(
        endpoint=endpoint,
        model=model,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        timeout=timeout,
    )
    try:
        parsed = extract_json_object(result.text)
    except ValueError:
        return {}
    scores: dict[str, int] = {}
    for item in parsed.get("scores", []):
        path = item.get("path")
        score = item.get("score")
        if isinstance(path, str) and isinstance(score, int):
            scores[path] = max(1, min(5, score))
    return scores


def repair_json_object(
    *,
    endpoint: str,
    model: str,
    text: str,
    timeout: int = 20,
) -> dict[str, Any]:
    """Attempt to repair malformed JSON using a language model."""
    system_prompt = (
        "Convert the provided model output into a single strict JSON object. "
        "Return JSON only. Preserve meaning, but do not add new findings."
    )
    user_prompt = json.dumps(
        {
            "raw_output": text,
            "required_shape": {
                "candidates": [
                    {
                        "summary": "string",
                        "seed_files": ["string"],
                        "evidence": [
                            {
                                "path": "string",
                                "line": 123,
                                "summary": "string",
                                "snippet": "string",
                            }
                        ],
                        "cwe_tags": ["CWE-xxx"],
                        "confidence": "low|medium|high",
                        "severity": "low|medium|high|critical",
                        "verification_status": "confirmed|manual_review_required",
                        "public_case_match": "optional-string",
                    }
                ]
            },
        },
        indent=2,
    )
    repaired = post_chat_completion(
        endpoint=endpoint,
        model=model,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        timeout=timeout,
    )
    return extract_json_object(repaired.text)


def extract_json_object(text: str) -> dict[str, Any]:
    """Extract and parse a JSON object from text, trying multiple strategies."""
    candidates = [text]
    fenced = re.findall(r"```(?:json)?\s*(.*?)```", text, flags=re.DOTALL | re.IGNORECASE)
    candidates.extend(fenced)
    object_match = re.search(r"\{.*\}", text, flags=re.DOTALL)
    if object_match:
        candidates.append(object_match.group(0))
    for candidate in candidates:
        normalized = candidate.strip()
        if not normalized:
            continue
        for variant in (normalized, _strip_trailing_commas(normalized)):
            try:
                parsed = json.loads(variant)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                return parsed
    raise ValueError("no json object found")


def _strip_trailing_commas(text: str) -> str:
    return re.sub(r",\s*([}\]])", r"\1", text)
