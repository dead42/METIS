"""
METIS LLM Provider Abstraction Layer

Provides a unified interface for multiple LLM backends:
  - Ollama (external, default)
  - OpenAI / OpenAI-compatible (Azure, vLLM, LiteLLM, etc.)
  - Anthropic Claude

All providers are treated as external services. Each provider implements
the same interface so the MetisAIAgent can switch backends without
changing its logic.

Configuration is driven by environment variables and/or admin settings:
  LLM_PROVIDER       = ollama | openai | anthropic   (default: ollama)
  LLM_API_BASE_URL   = http://localhost:11434  (Ollama) or https://api.openai.com/v1
  LLM_MODEL          = qwen3:14b (or gpt-4o-mini, claude-sonnet-4-20250514, etc.)
  LLM_API_KEY        = sk-...  (for OpenAI / Anthropic)

Backward-compatible env vars (OLLAMA_URL, OLLAMA_MODEL) are still read
as fallbacks but LLM_* vars take precedence.
"""

import json
import logging
import os
import time
from abc import ABC, abstractmethod
from typing import Any, AsyncIterator, Dict, List, Optional

import httpx

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
#  Configuration
# ---------------------------------------------------------------------------

LLM_PROVIDER = os.getenv("LLM_PROVIDER", "ollama")

# Unified provider config — used by ALL providers including Ollama
# NOTE: docker-compose may inject an empty string (e.g. ${VAR:-}) for unset
# vars, so `or` fallbacks are used instead of os.getenv's default= argument,
# which only applies when the var is entirely absent.
LLM_API_KEY = os.getenv("LLM_API_KEY") or ""
LLM_API_BASE_URL = os.getenv("LLM_API_BASE_URL") or "http://localhost:11434"
LLM_MODEL = os.getenv("LLM_MODEL") or "qwen3:14b"
LLM_VISION_MODEL = os.getenv("LLM_VISION_MODEL") or ""

# Backward-compat aliases (resolve to unified vars)
OLLAMA_URL = os.getenv("OLLAMA_URL") or LLM_API_BASE_URL
DEFAULT_OLLAMA_MODEL = os.getenv("OLLAMA_MODEL") or LLM_MODEL
VISION_MODEL = os.getenv("OLLAMA_VISION_MODEL") or LLM_VISION_MODEL or "llama3.2-vision:latest"

# Timeouts
LLM_TIMEOUT = float(os.getenv("LLM_TIMEOUT", "120"))
LLM_CONNECT_TIMEOUT = float(os.getenv("LLM_CONNECT_TIMEOUT", "10"))


# ---------------------------------------------------------------------------
#  Abstract base provider
# ---------------------------------------------------------------------------

class BaseLLMProvider(ABC):
    """Abstract interface every LLM provider must implement."""

    provider_name: str = "base"

    @abstractmethod
    async def chat(
        self,
        model: str,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict]] = None,
        stream: bool = False,
        temperature: float = 0.1,
        num_predict: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Send a chat completion with optional tool definitions.

        Must return a dict with at least:
            {
                "message": {
                    "role": "assistant",
                    "content": str | None,
                    "tool_calls": [...]   # optional
                }
            }

        Tool calls must be normalised to Ollama format:
            [{"function": {"name": "...", "arguments": {...}}}]
        """
        ...

    @abstractmethod
    async def chat_stream(
        self,
        model: str,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict]] = None,
        temperature: float = 0.1,
    ) -> AsyncIterator[Dict[str, Any]]:
        """
        Streaming chat completion. Yields dicts with partial content:
            {"delta": "token text", "done": False}
            {"delta": "", "done": True, "tool_calls": [...]}  # if tools
        """
        ...

    @abstractmethod
    async def vision_analyze(
        self,
        model: str,
        image_b64: str,
        prompt: str,
    ) -> str:
        """Send an image for analysis. Returns the model's text response."""
        ...

    @abstractmethod
    async def health_check(self) -> Dict[str, Any]:
        """
        Check provider connectivity.
        Returns: {"status": "connected"|"disconnected"|"error", "url": str, ...}
        """
        ...

    @abstractmethod
    async def list_models(self) -> List[Dict[str, Any]]:
        """List available models. Returns list of model info dicts."""
        ...

    async def pull_model(self, model: str) -> bool:
        """Pull/download a model. Only applicable for Ollama."""
        return False

    async def close(self):
        """Clean up resources."""
        pass


# ---------------------------------------------------------------------------
#  Ollama Provider
# ---------------------------------------------------------------------------

class OllamaProvider(BaseLLMProvider):
    """Ollama inference provider (external instance)."""

    provider_name = "ollama"

    def __init__(self, base_url: str = OLLAMA_URL):
        self._base_url = base_url.rstrip("/")
        self._client: Optional[httpx.AsyncClient] = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self._base_url,
                timeout=httpx.Timeout(
                    connect=LLM_CONNECT_TIMEOUT,
                    read=LLM_TIMEOUT,
                    write=10.0,
                    pool=10.0,
                ),
            )
        return self._client

    async def chat(
        self,
        model: str,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict]] = None,
        stream: bool = False,
        temperature: float = 0.1,
        num_predict: Optional[int] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "model": model,
            "messages": messages,
            "stream": False,
            "options": {
                "temperature": temperature,
                "num_ctx": 32768,
                "top_p": 0.9,
                "repeat_penalty": 1.1,
            },
        }
        if num_predict is not None:
            payload["options"]["num_predict"] = num_predict
        if tools:
            payload["tools"] = tools

        client = self._get_client()
        try:
            resp = await client.post("/api/chat", json=payload)
            resp.raise_for_status()
            return resp.json()
        except httpx.HTTPStatusError as e:
            # If the model doesn't support tools, retry without them
            if e.response.status_code == 400 and tools and "does not support tools" in e.response.text:
                logger.warning(f"Model {model} does not support tools — retrying without tools")
                payload.pop("tools", None)
                resp = await client.post("/api/chat", json=payload)
                resp.raise_for_status()
                return resp.json()
            logger.error(f"Ollama HTTP error: {e.response.status_code} — {e.response.text[:500]}")
            raise
        except httpx.TimeoutException:
            logger.error("Ollama request timed out")
            raise
        except httpx.ConnectError:
            logger.error(f"Cannot connect to Ollama at {self._base_url}")
            raise

    async def chat_stream(
        self,
        model: str,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict]] = None,
        temperature: float = 0.1,
    ) -> AsyncIterator[Dict[str, Any]]:
        payload: Dict[str, Any] = {
            "model": model,
            "messages": messages,
            "stream": True,
            "options": {
                "temperature": temperature,
                "num_ctx": 32768,
                "top_p": 0.9,
                "repeat_penalty": 1.1,
            },
        }
        if tools:
            payload["tools"] = tools

        client = self._get_client()
        try:
            async with client.stream("POST", "/api/chat", json=payload) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if not line.strip():
                        continue
                    try:
                        chunk = json.loads(line)
                        msg = chunk.get("message", {})
                        done = chunk.get("done", False)

                        tool_calls = msg.get("tool_calls")
                        if tool_calls:
                            yield {"delta": "", "done": True, "tool_calls": tool_calls}
                        else:
                            yield {
                                "delta": msg.get("content", ""),
                                "done": done,
                            }
                    except json.JSONDecodeError:
                        continue
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 400 and tools and "does not support tools" in (e.response.text or ""):
                logger.warning(f"Model {model} does not support tools (stream) — retrying without tools")
                payload.pop("tools", None)
                async with client.stream("POST", "/api/chat", json=payload) as resp:
                    resp.raise_for_status()
                    async for line in resp.aiter_lines():
                        if not line.strip():
                            continue
                        try:
                            chunk = json.loads(line)
                            msg = chunk.get("message", {})
                            done = chunk.get("done", False)
                            yield {
                                "delta": msg.get("content", ""),
                                "done": done,
                            }
                        except json.JSONDecodeError:
                            continue
            else:
                logger.error(f"Ollama stream HTTP error: {e.response.status_code}")
                raise

    async def vision_analyze(
        self,
        model: str,
        image_b64: str,
        prompt: str,
    ) -> str:
        payload = {
            "model": model,
            "messages": [
                {
                    "role": "user",
                    "content": prompt,
                    "images": [image_b64],
                }
            ],
            "stream": False,
            "options": {"temperature": 0.1, "num_ctx": 8192},
        }

        client = self._get_client()
        try:
            resp = await client.post("/api/chat", json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data.get("message", {}).get("content", "No analysis returned.")
        except httpx.TimeoutException:
            logger.error("Vision model timed out")
            return "Error: Vision model timed out. The image may be too large."
        except httpx.HTTPStatusError as e:
            logger.error(f"Vision HTTP error: {e.response.status_code}")
            return f"Error: Vision model returned HTTP {e.response.status_code}."
        except httpx.ConnectError:
            logger.error("Cannot connect to Ollama for vision")
            return "Error: Cannot connect to the vision model."

    async def health_check(self) -> Dict[str, Any]:
        try:
            client = self._get_client()
            resp = await client.get("/api/tags")
            resp.raise_for_status()
            models = resp.json().get("models", [])
            return {
                "status": "connected",
                "provider": "ollama",
                "url": self._base_url,
                "models": [
                    {
                        "name": m.get("name", ""),
                        "size": m.get("size", 0),
                        "modified_at": m.get("modified_at", ""),
                        "details": m.get("details", {}),
                    }
                    for m in models
                ],
                "model_count": len(models),
            }
        except httpx.ConnectError:
            return {"status": "disconnected", "provider": "ollama", "url": self._base_url, "error": "Cannot connect to Ollama"}
        except Exception as e:
            return {"status": "error", "provider": "ollama", "url": self._base_url, "error": str(e)}

    async def list_models(self) -> List[Dict[str, Any]]:
        client = self._get_client()
        try:
            resp = await client.get("/api/tags")
            resp.raise_for_status()
            return resp.json().get("models", [])
        except Exception as e:
            logger.warning(f"Failed to list Ollama models: {e}")
            return []

    async def pull_model(self, model: str) -> bool:
        client = self._get_client()
        try:
            resp = await client.post(
                "/api/pull",
                json={"name": model, "stream": False},
                timeout=httpx.Timeout(connect=10.0, read=600.0, write=10.0, pool=10.0),
            )
            resp.raise_for_status()
            return True
        except Exception as e:
            logger.error(f"Failed to pull model '{model}': {e}")
            return False

    async def close(self):
        if self._client:
            await self._client.aclose()
            self._client = None


# ---------------------------------------------------------------------------
#  OpenAI-Compatible Provider (works with OpenAI, Azure, vLLM, LiteLLM)
# ---------------------------------------------------------------------------

class OpenAIProvider(BaseLLMProvider):
    """
    OpenAI-compatible API provider.

    Works with:
      - OpenAI API (api.openai.com)
      - Azure OpenAI
      - vLLM (local GPU inference)
      - LiteLLM proxy
      - Any OpenAI-compatible endpoint
    """

    provider_name = "openai"

    def __init__(
        self,
        api_key: str = LLM_API_KEY,
        base_url: str = LLM_API_BASE_URL,
        default_model: str = LLM_MODEL,
    ):
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._default_model = default_model
        self._client: Optional[httpx.AsyncClient] = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            headers = {
                "Content-Type": "application/json",
            }
            if self._api_key:
                headers["Authorization"] = f"Bearer {self._api_key}"

            self._client = httpx.AsyncClient(
                base_url=self._base_url,
                headers=headers,
                timeout=httpx.Timeout(
                    connect=LLM_CONNECT_TIMEOUT,
                    read=LLM_TIMEOUT,
                    write=10.0,
                    pool=10.0,
                ),
            )
        return self._client

    def _convert_tools_to_openai(self, tools: List[Dict]) -> List[Dict]:
        """Ensure tools are in OpenAI function-calling format."""
        # Ollama and OpenAI use the same schema, but normalise just in case
        converted = []
        for t in tools:
            if "type" in t and t["type"] == "function":
                converted.append(t)
            elif "function" in t:
                converted.append({"type": "function", "function": t["function"]})
            else:
                converted.append({"type": "function", "function": t})
        return converted

    def _normalise_tool_calls(self, tool_calls: List[Dict]) -> List[Dict]:
        """
        Convert OpenAI tool_calls format to Ollama format for the agent.

        OpenAI: [{"id": "...", "type": "function", "function": {"name": "...", "arguments": "{...}"}}]
        Ollama: [{"function": {"name": "...", "arguments": {...}}}]
        """
        normalised = []
        for tc in tool_calls:
            func = tc.get("function", {})
            args = func.get("arguments", "{}")
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {}
            normalised.append({
                "function": {
                    "name": func.get("name", "unknown"),
                    "arguments": args,
                }
            })
        return normalised

    def _convert_messages_for_openai(self, messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Convert Ollama-style messages to OpenAI format.
        Main difference: tool results need tool_call_id in OpenAI.
        """
        from collections import deque
        converted = []
        pending_tool_call_ids = deque()

        for msg in messages:
            role = msg.get("role", "user")

            if role == "assistant" and msg.get("tool_calls"):
                # Convert Ollama tool_calls back to OpenAI format
                openai_tcs = []
                for i, tc in enumerate(msg.get("tool_calls", [])):
                    func = tc.get("function", {})
                    tc_id = f"call_{i}_{func.get('name', 'unknown')}"
                    pending_tool_call_ids.append(tc_id)
                    openai_tcs.append({
                        "id": tc_id,
                        "type": "function",
                        "function": {
                            "name": func.get("name", ""),
                            "arguments": json.dumps(func.get("arguments", {})),
                        },
                    })
                converted.append({
                    "role": "assistant",
                    "content": msg.get("content") or None,
                    "tool_calls": openai_tcs,
                })
            elif role == "tool":
                # OpenAI requires tool_call_id for tool responses
                tc_id = pending_tool_call_ids.popleft() if pending_tool_call_ids else "call_0_unknown"
                converted.append({
                    "role": "tool",
                    "tool_call_id": tc_id,
                    "content": msg.get("content", ""),
                })
            else:
                converted.append({"role": role, "content": msg.get("content", "")})

        return converted

    async def chat(
        self,
        model: str,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict]] = None,
        stream: bool = False,
        temperature: float = 0.1,
        num_predict: Optional[int] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "model": model or self._default_model,
            "messages": self._convert_messages_for_openai(messages),
            "temperature": temperature,
            "stream": False,
        }
        if num_predict is not None:
            payload["max_tokens"] = num_predict
        if tools:
            payload["tools"] = self._convert_tools_to_openai(tools)

        client = self._get_client()
        try:
            resp = await client.post("/chat/completions", json=payload)
            resp.raise_for_status()
            data = resp.json()

            choice = data.get("choices", [{}])[0]
            msg = choice.get("message", {})

            # Normalise response to Ollama format
            result = {
                "message": {
                    "role": "assistant",
                    "content": msg.get("content") or "",
                }
            }

            # Convert tool calls to Ollama format
            if msg.get("tool_calls"):
                result["message"]["tool_calls"] = self._normalise_tool_calls(msg["tool_calls"])

            return result
        except httpx.TimeoutException:
            logger.error("OpenAI request timed out")
            raise
        except httpx.HTTPStatusError as e:
            body = e.response.text[:500] if e.response else "unknown"
            logger.error(f"OpenAI HTTP error: {e.response.status_code} — {body}")
            raise
        except httpx.ConnectError:
            logger.error(f"Cannot connect to OpenAI API at {self._base_url}")
            raise

    async def chat_stream(
        self,
        model: str,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict]] = None,
        temperature: float = 0.1,
    ) -> AsyncIterator[Dict[str, Any]]:
        payload: Dict[str, Any] = {
            "model": model or self._default_model,
            "messages": self._convert_messages_for_openai(messages),
            "temperature": temperature,
            "stream": True,
        }
        if tools:
            payload["tools"] = self._convert_tools_to_openai(tools)

        client = self._get_client()
        accumulated_tool_calls = {}

        async with client.stream("POST", "/chat/completions", json=payload) as resp:
            resp.raise_for_status()
            async for line in resp.aiter_lines():
                line = line.strip()
                if not line or not line.startswith("data: "):
                    continue
                data_str = line[6:]
                if data_str == "[DONE]":
                    # If we accumulated tool calls, yield them
                    if accumulated_tool_calls:
                        tool_calls = []
                        for idx in sorted(accumulated_tool_calls.keys()):
                            tc = accumulated_tool_calls[idx]
                            args_str = tc.get("arguments", "")
                            try:
                                args = json.loads(args_str)
                            except json.JSONDecodeError:
                                args = {}
                            tool_calls.append({
                                "function": {
                                    "name": tc.get("name", "unknown"),
                                    "arguments": args,
                                }
                            })
                        yield {"delta": "", "done": True, "tool_calls": tool_calls}
                    else:
                        yield {"delta": "", "done": True}
                    return

                try:
                    chunk = json.loads(data_str)
                except json.JSONDecodeError:
                    continue

                choice = chunk.get("choices", [{}])[0]
                delta = choice.get("delta", {})

                # Accumulate streamed tool calls
                if delta.get("tool_calls"):
                    for tc_delta in delta["tool_calls"]:
                        idx = tc_delta.get("index", 0)
                        if idx not in accumulated_tool_calls:
                            accumulated_tool_calls[idx] = {
                                "name": "",
                                "arguments": "",
                            }
                        func = tc_delta.get("function", {})
                        if func.get("name"):
                            accumulated_tool_calls[idx]["name"] = func["name"]
                        if func.get("arguments"):
                            accumulated_tool_calls[idx]["arguments"] += func["arguments"]
                elif delta.get("content"):
                    yield {
                        "delta": delta["content"],
                        "done": False,
                    }

    async def vision_analyze(
        self,
        model: str,
        image_b64: str,
        prompt: str,
    ) -> str:
        vision_model = model or LLM_VISION_MODEL or self._default_model
        payload = {
            "model": vision_model,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {
                            "type": "image_url",
                            "image_url": {
                                "url": f"data:image/png;base64,{image_b64}",
                            },
                        },
                    ],
                }
            ],
            "temperature": 0.1,
            "max_tokens": 4096,
            "stream": False,
        }

        client = self._get_client()
        try:
            resp = await client.post("/chat/completions", json=payload)
            resp.raise_for_status()
            data = resp.json()
            return data.get("choices", [{}])[0].get("message", {}).get("content", "No analysis returned.")
        except httpx.TimeoutException:
            return "Error: Vision model timed out."
        except httpx.HTTPStatusError as e:
            logger.error(f"OpenAI Vision HTTP error: {e.response.status_code}")
            return f"Error: Vision model returned HTTP {e.response.status_code}."
        except httpx.ConnectError:
            return "Error: Cannot connect to the OpenAI API."

    async def health_check(self) -> Dict[str, Any]:
        client = self._get_client()
        try:
            resp = await client.get("/models")
            resp.raise_for_status()
            data = resp.json()
            models = data.get("data", [])
            return {
                "status": "connected",
                "provider": "openai",
                "url": self._base_url,
                "models": [
                    {
                        "name": m.get("id", ""),
                        "owned_by": m.get("owned_by", ""),
                        "created": m.get("created", 0),
                    }
                    for m in models
                ],
                "model_count": len(models),
            }
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 401:
                return {"status": "error", "provider": "openai", "url": self._base_url, "error": "Invalid API key"}
            return {"status": "error", "provider": "openai", "url": self._base_url, "error": f"HTTP {e.response.status_code}"}
        except httpx.ConnectError:
            return {"status": "disconnected", "provider": "openai", "url": self._base_url, "error": "Cannot connect"}
        except Exception as e:
            return {"status": "error", "provider": "openai", "url": self._base_url, "error": str(e)}

    async def list_models(self) -> List[Dict[str, Any]]:
        client = self._get_client()
        try:
            resp = await client.get("/models")
            resp.raise_for_status()
            data = resp.json()
            return [
                {"name": m.get("id", ""), "owned_by": m.get("owned_by", "")}
                for m in data.get("data", [])
            ]
        except Exception as e:
            logger.warning(f"Failed to list OpenAI models: {e}")
            return []

    async def close(self):
        if self._client:
            await self._client.aclose()
            self._client = None


# ---------------------------------------------------------------------------
#  Anthropic Provider
# ---------------------------------------------------------------------------

class AnthropicProvider(BaseLLMProvider):
    """
    Anthropic Claude API provider.

    Claude uses a different message format than OpenAI/Ollama, so this
    provider handles all the translation.
    """

    provider_name = "anthropic"

    def __init__(
        self,
        api_key: str = LLM_API_KEY,
        default_model: str = LLM_MODEL or "claude-sonnet-4-20250514",
    ):
        self._api_key = api_key
        self._base_url = "https://api.anthropic.com"
        self._default_model = default_model
        self._client: Optional[httpx.AsyncClient] = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                base_url=self._base_url,
                headers={
                    "Content-Type": "application/json",
                    "x-api-key": self._api_key,
                    "anthropic-version": "2023-06-01",
                },
                timeout=httpx.Timeout(
                    connect=LLM_CONNECT_TIMEOUT,
                    read=LLM_TIMEOUT,
                    write=10.0,
                    pool=10.0,
                ),
            )
        return self._client

    def _convert_tools_to_anthropic(self, tools: List[Dict]) -> List[Dict]:
        """Convert OpenAI/Ollama tool format to Anthropic format."""
        converted = []
        for t in tools:
            func = t.get("function", t)
            converted.append({
                "name": func.get("name", ""),
                "description": func.get("description", ""),
                "input_schema": func.get("parameters", {"type": "object", "properties": {}}),
            })
        return converted

    def _convert_messages_for_anthropic(
        self, messages: List[Dict[str, Any]]
    ) -> tuple:
        """
        Convert Ollama-style messages to Anthropic format.

        Returns (system_prompt, messages_list).
        Anthropic requires system prompt as a top-level field, not a message.
        """
        system_parts = []
        converted = []

        for msg in messages:
            role = msg.get("role", "user")

            if role == "system":
                system_parts.append(msg.get("content", ""))
            elif role == "assistant" and msg.get("tool_calls"):
                # Convert tool calls to Anthropic tool_use blocks
                content = []
                if msg.get("content"):
                    content.append({"type": "text", "text": msg["content"]})
                for i, tc in enumerate(msg["tool_calls"]):
                    func = tc.get("function", {})
                    content.append({
                        "type": "tool_use",
                        "id": f"toolu_{i}_{func.get('name', 'unknown')}",
                        "name": func.get("name", ""),
                        "input": func.get("arguments", {}),
                    })
                converted.append({"role": "assistant", "content": content})
            elif role == "tool":
                # Anthropic expects tool results as user messages with tool_result blocks
                # Find the matching tool_use_id from the last assistant message
                tool_use_id = "toolu_0_unknown"
                if converted:
                    last = converted[-1]
                    if last.get("role") == "assistant":
                        for block in last.get("content", []):
                            if block.get("type") == "tool_use":
                                tool_use_id = block.get("id", tool_use_id)

                # Check if the last converted message is already a user with tool_result
                if converted and converted[-1].get("role") == "user" and isinstance(converted[-1].get("content"), list):
                    # Append to existing user message
                    converted[-1]["content"].append({
                        "type": "tool_result",
                        "tool_use_id": tool_use_id,
                        "content": msg.get("content", ""),
                    })
                else:
                    converted.append({
                        "role": "user",
                        "content": [{
                            "type": "tool_result",
                            "tool_use_id": tool_use_id,
                            "content": msg.get("content", ""),
                        }],
                    })
            elif role == "assistant":
                converted.append({"role": "assistant", "content": msg.get("content", "")})
            else:
                converted.append({"role": "user", "content": msg.get("content", "")})

        # Merge consecutive same-role messages (Anthropic requirement)
        merged = []
        for msg in converted:
            if merged and merged[-1]["role"] == msg["role"]:
                prev_content = merged[-1]["content"]
                new_content = msg["content"]
                if isinstance(prev_content, str) and isinstance(new_content, str):
                    merged[-1]["content"] = prev_content + "\n\n" + new_content
                elif isinstance(prev_content, list) and isinstance(new_content, list):
                    merged[-1]["content"].extend(new_content)
                elif isinstance(prev_content, str) and isinstance(new_content, list):
                    merged[-1]["content"] = [{"type": "text", "text": prev_content}] + new_content
                elif isinstance(prev_content, list) and isinstance(new_content, str):
                    merged[-1]["content"].append({"type": "text", "text": new_content})
            else:
                merged.append(msg)

        system_prompt = "\n\n".join(system_parts) if system_parts else ""
        return system_prompt, merged

    def _normalise_anthropic_response(self, data: Dict) -> Dict[str, Any]:
        """Convert Anthropic response to Ollama-compatible format."""
        content_blocks = data.get("content", [])

        text_parts = []
        tool_calls = []

        for block in content_blocks:
            if block.get("type") == "text":
                text_parts.append(block.get("text", ""))
            elif block.get("type") == "tool_use":
                tool_calls.append({
                    "function": {
                        "name": block.get("name", ""),
                        "arguments": block.get("input", {}),
                    }
                })

        result = {
            "message": {
                "role": "assistant",
                "content": "\n".join(text_parts) if text_parts else "",
            }
        }
        if tool_calls:
            result["message"]["tool_calls"] = tool_calls

        return result

    async def chat(
        self,
        model: str,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict]] = None,
        stream: bool = False,
        temperature: float = 0.1,
        num_predict: Optional[int] = None,
    ) -> Dict[str, Any]:
        system_prompt, converted_messages = self._convert_messages_for_anthropic(messages)

        payload: Dict[str, Any] = {
            "model": model or self._default_model,
            "messages": converted_messages,
            "max_tokens": num_predict or 4096,
            "temperature": temperature,
        }
        if system_prompt:
            payload["system"] = system_prompt
        if tools:
            payload["tools"] = self._convert_tools_to_anthropic(tools)

        client = self._get_client()
        try:
            resp = await client.post("/v1/messages", json=payload)
            resp.raise_for_status()
            data = resp.json()
            return self._normalise_anthropic_response(data)
        except httpx.TimeoutException:
            logger.error("Anthropic request timed out")
            raise
        except httpx.HTTPStatusError as e:
            body = e.response.text[:500] if e.response else "unknown"
            logger.error(f"Anthropic HTTP error: {e.response.status_code} — {body}")
            raise
        except httpx.ConnectError:
            logger.error("Cannot connect to Anthropic API")
            raise

    async def chat_stream(
        self,
        model: str,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict]] = None,
        temperature: float = 0.1,
    ) -> AsyncIterator[Dict[str, Any]]:
        system_prompt, converted_messages = self._convert_messages_for_anthropic(messages)

        payload: Dict[str, Any] = {
            "model": model or self._default_model,
            "messages": converted_messages,
            "max_tokens": 4096,
            "temperature": temperature,
            "stream": True,
        }
        if system_prompt:
            payload["system"] = system_prompt
        if tools:
            payload["tools"] = self._convert_tools_to_anthropic(tools)

        client = self._get_client()
        accumulated_tool_calls = {}

        async with client.stream("POST", "/v1/messages", json=payload) as resp:
            resp.raise_for_status()
            async for line in resp.aiter_lines():
                line = line.strip()
                if not line or not line.startswith("data: "):
                    continue
                data_str = line[6:]
                if data_str == "[DONE]":
                    break

                try:
                    event = json.loads(data_str)
                except json.JSONDecodeError:
                    continue

                event_type = event.get("type", "")

                if event_type == "content_block_start":
                    block = event.get("content_block", {})
                    if block.get("type") == "tool_use":
                        idx = event.get("index", 0)
                        accumulated_tool_calls[idx] = {
                            "name": block.get("name", ""),
                            "arguments": "",
                        }
                elif event_type == "content_block_delta":
                    delta = event.get("delta", {})
                    if delta.get("type") == "text_delta":
                        yield {"delta": delta.get("text", ""), "done": False}
                    elif delta.get("type") == "input_json_delta":
                        idx = event.get("index", 0)
                        if idx in accumulated_tool_calls:
                            accumulated_tool_calls[idx]["arguments"] += delta.get("partial_json", "")
                elif event_type == "message_stop":
                    if accumulated_tool_calls:
                        tool_calls = []
                        for idx in sorted(accumulated_tool_calls.keys()):
                            tc = accumulated_tool_calls[idx]
                            try:
                                args = json.loads(tc.get("arguments", "{}"))
                            except json.JSONDecodeError:
                                args = {}
                            tool_calls.append({
                                "function": {
                                    "name": tc["name"],
                                    "arguments": args,
                                }
                            })
                        yield {"delta": "", "done": True, "tool_calls": tool_calls}
                    else:
                        yield {"delta": "", "done": True}
                    return

    async def vision_analyze(
        self,
        model: str,
        image_b64: str,
        prompt: str,
    ) -> str:
        vision_model = model or self._default_model
        payload = {
            "model": vision_model,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "image",
                            "source": {
                                "type": "base64",
                                "media_type": "image/png",
                                "data": image_b64,
                            },
                        },
                        {"type": "text", "text": prompt},
                    ],
                }
            ],
            "max_tokens": 4096,
            "temperature": 0.1,
        }

        client = self._get_client()
        try:
            resp = await client.post("/v1/messages", json=payload)
            resp.raise_for_status()
            data = resp.json()
            content_blocks = data.get("content", [])
            for block in content_blocks:
                if block.get("type") == "text":
                    return block.get("text", "No analysis returned.")
            return "No analysis returned."
        except httpx.TimeoutException:
            return "Error: Anthropic vision request timed out."
        except httpx.HTTPStatusError as e:
            logger.error(f"Anthropic Vision HTTP error: {e.response.status_code}")
            return f"Error: Anthropic returned HTTP {e.response.status_code}."
        except httpx.ConnectError:
            return "Error: Cannot connect to the Anthropic API."

    async def health_check(self) -> Dict[str, Any]:
        if not self._api_key:
            return {
                "status": "error",
                "provider": "anthropic",
                "url": self._base_url,
                "error": "No API key configured",
            }
        # Anthropic doesn't have a /models endpoint — try a minimal request
        client = self._get_client()
        try:
            resp = await client.post(
                "/v1/messages",
                json={
                    "model": self._default_model,
                    "messages": [{"role": "user", "content": "ping"}],
                    "max_tokens": 1,
                },
            )
            resp.raise_for_status()
            return {
                "status": "connected",
                "provider": "anthropic",
                "url": self._base_url,
                "models": [{"name": self._default_model}],
                "model_count": 1,
            }
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 401:
                return {"status": "error", "provider": "anthropic", "url": self._base_url, "error": "Invalid API key"}
            return {"status": "error", "provider": "anthropic", "url": self._base_url, "error": f"HTTP {e.response.status_code}"}
        except httpx.ConnectError:
            return {"status": "disconnected", "provider": "anthropic", "url": self._base_url, "error": "Cannot connect"}
        except Exception as e:
            return {"status": "error", "provider": "anthropic", "url": self._base_url, "error": str(e)}

    async def list_models(self) -> List[Dict[str, Any]]:
        # Anthropic doesn't expose a model listing API — return known models
        known_models = [
            {"name": "claude-sonnet-4-20250514", "description": "Most intelligent model"},
            {"name": "claude-3-5-sonnet-20241022", "description": "Best balance of intelligence and speed"},
            {"name": "claude-3-5-haiku-20241022", "description": "Fastest model"},
            {"name": "claude-3-opus-20240229", "description": "Most capable (legacy)"},
        ]
        return known_models

    async def close(self):
        if self._client:
            await self._client.aclose()
            self._client = None


# ---------------------------------------------------------------------------
#  Provider Manager — singleton that provides the active LLM provider
# ---------------------------------------------------------------------------

PROVIDER_REGISTRY = {
    "ollama": OllamaProvider,
    "openai": OpenAIProvider,
    "anthropic": AnthropicProvider,
}


class LLMProviderManager:
    """
    Manages the active LLM provider.

    All providers (including Ollama) are treated as external services.
    Provides a way to switch providers at runtime (e.g., from admin UI)
    and exposes the active provider's interface.
    """

    def __init__(self):
        self._provider: Optional[BaseLLMProvider] = None
        self._provider_name: str = ""

    @property
    def provider(self) -> BaseLLMProvider:
        if self._provider is None:
            self._init_from_env()
        return self._provider

    @property
    def ollama(self) -> Optional[OllamaProvider]:
        """Get the Ollama provider if it's the active one (for vision/model management)."""
        if isinstance(self._provider, OllamaProvider):
            return self._provider
        return None

    @property
    def provider_name(self) -> str:
        if self._provider is None:
            self._init_from_env()
        return self._provider_name

    def _init_from_env(self):
        """Initialise provider from environment variables."""
        provider_type = LLM_PROVIDER.lower().strip()
        logger.info(f"Initialising LLM provider: {provider_type}")

        if provider_type == "openai":
            self._provider = OpenAIProvider(
                api_key=LLM_API_KEY,
                base_url=LLM_API_BASE_URL,
                default_model=LLM_MODEL,
            )
            self._provider_name = "openai"
        elif provider_type == "anthropic":
            self._provider = AnthropicProvider(
                api_key=LLM_API_KEY,
                default_model=LLM_MODEL or "claude-sonnet-4-20250514",
            )
            self._provider_name = "anthropic"
        else:
            # Default to Ollama (external instance)
            self._provider = OllamaProvider(LLM_API_BASE_URL)
            self._provider_name = "ollama"

    async def switch_provider(
        self,
        provider_type: str,
        api_key: str = "",
        base_url: str = "",
        model: str = "",
    ) -> Dict[str, Any]:
        """
        Switch the active LLM provider at runtime.

        Returns the health check result for the new provider.
        """
        provider_type = provider_type.lower().strip()
        if provider_type not in PROVIDER_REGISTRY:
            return {"status": "error", "error": f"Unknown provider: {provider_type}"}

        # Build new provider first (validate before closing old)
        new_provider = None
        if provider_type == "ollama":
            url = base_url or LLM_API_BASE_URL
            new_provider = OllamaProvider(url)
        elif provider_type == "openai":
            new_provider = OpenAIProvider(
                api_key=api_key or LLM_API_KEY,
                base_url=base_url or LLM_API_BASE_URL,
                default_model=model or LLM_MODEL,
            )
        elif provider_type == "anthropic":
            new_provider = AnthropicProvider(
                api_key=api_key or LLM_API_KEY,
                default_model=model or LLM_MODEL or "claude-sonnet-4-20250514",
            )

        # Run health check on new provider before switching
        health = await new_provider.health_check()
        if health.get("status") == "error":
            # New provider failed — keep the previous provider active rather
            # than leaving self._provider null/stale.
            await new_provider.close()
            if self._provider is None:
                # No provider was ever initialised (e.g. very first call at
                # startup) — fall back to env defaults so something is active.
                self._init_from_env()
                logger.warning(
                    f"Switch to '{provider_type}' failed ({health.get('error')}); "
                    f"no previous provider was active — initialised env-default "
                    f"provider '{self._provider_name}' instead."
                )
            else:
                logger.warning(
                    f"Switch to '{provider_type}' failed ({health.get('error')}); "
                    f"still running previous provider '{self._provider_name}'."
                )
            return health

        # Health check passed — close old provider if different
        old_provider = self._provider
        if old_provider and self._provider_name != provider_type:
            await old_provider.close()

        self._provider = new_provider
        self._provider_name = provider_type

        logger.info(f"LLM provider switched to: {provider_type}")
        return health

    async def load_from_db(self, db_config: Optional[Dict[str, Any]]) -> None:
        """
        Restore provider configuration from a DB row (called on startup).

        ``db_config`` should be the dict returned by
        ``Database.get_ai_provider_config()``, or *None* if nothing saved yet.
        """
        if not db_config:
            logger.info("No saved AI provider config — using env defaults")
            return

        provider_type = (db_config.get("provider") or "ollama").lower().strip()
        base_url = db_config.get("base_url") or ""
        api_key = db_config.get("api_key_encrypted") or ""
        model = db_config.get("default_model") or ""

        logger.info(
            f"Restoring AI provider from DB: provider={provider_type}, "
            f"base_url={base_url or '(default)'}"
        )

        try:
            result = await self.switch_provider(
                provider_type=provider_type,
                api_key=api_key,
                base_url=base_url,
                model=model,
            )
            if result.get("status") == "error":
                # switch_provider does not raise on a failed health check — it
                # just returns an error dict and leaves self._provider untouched.
                # If no provider has been initialised yet (fresh startup), make
                # sure we still end up with a working env-default provider
                # instead of silently staying at None.
                if self._provider is None:
                    self._init_from_env()
                    logger.warning(
                        f"Restore of saved AI provider '{provider_type}' failed "
                        f"({result.get('error')}); falling back to env-default "
                        f"provider '{self._provider_name}'."
                    )
                else:
                    logger.warning(
                        f"Restore of saved AI provider '{provider_type}' failed "
                        f"({result.get('error')}); still running previous "
                        f"provider '{self._provider_name}'."
                    )
        except Exception as e:
            logger.warning(
                f"Failed to restore AI provider from DB ({e}). "
                "Falling back to env-var defaults."
            )
            if self._provider is None:
                self._init_from_env()

    async def close(self):
        """Close the active provider."""
        if self._provider:
            await self._provider.close()

    def get_config(self) -> Dict[str, Any]:
        """Get current provider configuration (safe for API responses — no API keys)."""
        provider_url = ""
        if self._provider_name == "ollama" and isinstance(self._provider, OllamaProvider):
            provider_url = self._provider._base_url
        elif isinstance(self._provider, OpenAIProvider):
            provider_url = self._provider._base_url if hasattr(self._provider, '_base_url') else LLM_API_BASE_URL

        default_model = LLM_MODEL
        if self._provider_name == "openai" and isinstance(self._provider, OpenAIProvider):
            default_model = self._provider._default_model
        elif self._provider_name == "anthropic" and isinstance(self._provider, AnthropicProvider):
            default_model = self._provider._default_model

        return {
            "provider": self._provider_name or LLM_PROVIDER,
            "available_providers": list(PROVIDER_REGISTRY.keys()),
            "base_url": provider_url,
            "default_model": default_model,
            "vision_model": VISION_MODEL,
        }


# Module-level singleton
provider_manager = LLMProviderManager()
