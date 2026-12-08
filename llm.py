"""Provider-agnostic LLM client. Backends: stub (offline), anthropic, ollama."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request

_PRICE_PER_1K = {"anthropic": 0.009, "ollama": 0.0, "stub": 0.0}
_OLLAMA_BASE = os.environ.get("OLLAMA_BASE", "http://192.168.233.1:11434")
_OLLAMA_URL = _OLLAMA_BASE + "/api/chat"


class LLM:
    def __init__(self, backend: str = "stub", model: str | None = None,
                 base: str | None = None):
        self.backend = backend
        self.model = model
        # per-instance endpoint so different roles (e.g. a remote reasoning model)
        # can target different Ollama servers; defaults to the OLLAMA_BASE global.
        self.base = (base or _OLLAMA_BASE).rstrip("/")
        self.url = self.base + "/api/chat"

    def complete(self, messages: list[dict]) -> tuple[str, float]:
        if self.backend == "stub":
            return self._stub(messages), 0.0
        if self.backend == "anthropic":
            return self._anthropic(messages)
        if self.backend == "ollama":
            return self._ollama(messages)
        raise ValueError(f"unknown backend: {self.backend}")

    def complete_stream(self, messages: list[dict]):
        """Yield text chunks as they generate. Falls back to one chunk for
        backends without streaming here."""
        if self.backend == "ollama":
            yield from self._ollama_stream(messages)
        else:
            text, _ = self.complete(messages)
            yield text

    @staticmethod
    def _no_think(messages):
        """qwen3 thinking models emit a <think> block that fights format=json
        (runaway generation -> HTTP 500). Force non-thinking with /no_think, which
        qwen3 honours regardless of Ollama version. Non-thinking models ignore it."""
        if not messages:
            return messages
        msgs = [dict(m) for m in messages]
        last = msgs[-1]
        if "/no_think" not in (last.get("content") or ""):
            last["content"] = (last.get("content") or "") + " /no_think"
        return msgs

    def complete_json(self, messages: list[dict], schema=None) -> tuple[str, float]:
        """Like complete(), but constrains output to valid JSON. Ollama supports
        format=json natively. Resilient: retries on error, and on total failure
        returns '{}' so the agent loop degrades gracefully instead of crashing."""
        if self.backend == "ollama":
            body = {"model": self.model or "qwen3:8b",
                    "messages": self._no_think(messages),
                    "stream": False, "think": False,
                    "format": schema if schema is not None else "json",
                    "options": {"num_ctx": 8192, "temperature": 0, "num_predict": 1536}}
            data = self._ollama_chat(body)
            if data is None:
                return "{}", 0.0          # safe fallback: loop nudges, no false success
            return data["message"]["content"], 0.0
        return self.complete(messages)

    # ---- resilient Ollama transport ---------------------------------------
    def _ollama_chat(self, body: dict, retries: int = 3):
        """POST to Ollama /api/chat with retry + backoff. Returns parsed JSON,
        or None after all retries fail (caller decides the fallback)."""
        payload = json.dumps(body).encode()
        last = ""
        for attempt in range(retries):
            try:
                req = urllib.request.Request(self.url, data=payload,
                                             headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=600) as r:
                    return json.loads(r.read())
            except urllib.error.HTTPError as e:
                detail = ""
                try:
                    detail = e.read(500).decode("utf-8", "replace")
                except Exception:
                    pass
                last = f"HTTP {e.code}: {detail}"
            except urllib.error.URLError as e:
                last = f"URLError: {e.reason}"
            except Exception as e:
                last = f"{type(e).__name__}: {e}"
            if attempt < retries - 1:
                time.sleep(1.5 * (attempt + 1))
        print(f"  [llm] ollama request failed after {retries} tries ({self.base}): {last}")
        return None

    def _anthropic(self, messages):
        import anthropic
        client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
        system = next((m["content"] for m in messages if m["role"] == "system"), "")
        turns = [m for m in messages if m["role"] != "system"]
        resp = client.messages.create(
            model=self.model or "claude-sonnet-4-5",
            max_tokens=1024, system=system, messages=turns)
        text = "".join(b.text for b in resp.content if b.type == "text")
        usd = ((resp.usage.input_tokens + resp.usage.output_tokens) / 1000
               * _PRICE_PER_1K["anthropic"])
        return text, usd

    def _ollama(self, messages):
        body = {"model": self.model or "qwen3:8b", "messages": messages,
                "stream": False, "options": {"num_ctx": 8192}}
        data = self._ollama_chat(body)
        if data is None:
            return "(model unavailable)", 0.0
        return data["message"]["content"], 0.0

    def _ollama_stream(self, messages):
        payload = json.dumps({"model": self.model or "qwen3:8b",
                              "messages": messages, "stream": True,
                              "options": {"num_ctx": 8192}}).encode()
        req = urllib.request.Request(self.url, data=payload,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                for raw in r:
                    raw = raw.strip()
                    if not raw:
                        continue
                    obj = json.loads(raw)
                    chunk = obj.get("message", {}).get("content", "")
                    if chunk:
                        yield chunk
                    if obj.get("done"):
                        break
        except Exception as e:
            yield f"\n[stream error: {type(e).__name__}: {e}]"

    def _stub(self, messages) -> str:
        last = messages[-1]["content"]
        low = last.lower()
        if "context from the knowledge base" in low:
            return "Based on the retrieved context [1]: (stub answer)."
        return "stub."

