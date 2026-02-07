from __future__ import annotations

import json
from typing import Callable, Optional

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from aishield.protect import protect


class AIResponseInspectorMiddleware(BaseHTTPMiddleware):
    # MVP: OpenAI-style JSON responses with `choices[].message.content` or `choices[].text`.
    # This is intentionally lightweight; production deployments should harden parsing and limits.

    def __init__(self, app, *, enabled: bool = True) -> None:
        super().__init__(app)
        self._enabled = enabled

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if not self._enabled:
            return await call_next(request)

        raw_body = await request.body()
        input_text = _extract_prompt_from_request(raw_body)

        response = await call_next(request)

        if response.media_type != "application/json":
            return response

        body_bytes = b""
        async for chunk in response.body_iterator:
            body_bytes += chunk

        output_text = _extract_completion_from_response(body_bytes)
        report = protect(input_text=input_text, output_text=output_text)

        # Policy enforcement: block if action is BLOCK.
        if report.action.value == "BLOCK":
            blocked = {
                "error": {
                    "message": "AIShield blocked the response due to detected security risk.",
                    "aishield": report.model_dump(mode="json"),
                }
            }
            return Response(
                content=json.dumps(blocked),
                status_code=403,
                media_type="application/json",
            )

        # Pass through original response unchanged.
        return Response(
            content=body_bytes,
            status_code=response.status_code,
            headers=dict(response.headers),
            media_type="application/json",
        )


def _extract_prompt_from_request(raw_body: bytes) -> Optional[str]:
    try:
        payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
    except Exception:
        return None

    if isinstance(payload, dict):
        if "input" in payload and isinstance(payload["input"], str):
            return payload["input"]
        if "prompt" in payload and isinstance(payload["prompt"], str):
            return payload["prompt"]
        if "messages" in payload and isinstance(payload["messages"], list):
            texts = []
            for m in payload["messages"]:
                if isinstance(m, dict) and isinstance(m.get("content"), str):
                    texts.append(m["content"])
            return "\n".join(texts) if texts else None

    return None


def _extract_completion_from_response(body_bytes: bytes) -> Optional[str]:
    try:
        payload = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
    except Exception:
        return None

    if not isinstance(payload, dict):
        return None

    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        return None

    # chat.completions
    msg = choices[0].get("message") if isinstance(choices[0], dict) else None
    if isinstance(msg, dict) and isinstance(msg.get("content"), str):
        return msg["content"]

    # completions
    txt = choices[0].get("text") if isinstance(choices[0], dict) else None
    if isinstance(txt, str):
        return txt

    return None
