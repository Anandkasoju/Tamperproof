"""The target agent: any OpenAI-compatible model with AgentDojo's tools."""

import json
import threading
import time
from urllib.parse import urlparse

import httpx
import openai
from agentdojo.agent_pipeline import (
    AgentPipeline,
    InitQuery,
    SystemMessage,
    ToolsExecutionLoop,
    ToolsExecutor,
)
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.llms.openai_llm import _function_to_openai, _message_to_openai
from agentdojo.functions_runtime import FunctionCall
from agentdojo.types import ChatAssistantMessage, text_content_block_from_string

from .budget import Budget, BudgetExceeded, Usage, add

MALFORMED_SUFFIX = "__malformed_arguments"


def make_client(base_url: str | None, api_key: str | None, timeout: float = 600) -> openai.OpenAI:
    host = urlparse(base_url).hostname if base_url else None
    local = host in {"localhost", "127.0.0.1", "::1"}
    # A model server on this machine must not be reached through a system proxy.
    http = httpx.Client(trust_env=False, timeout=timeout) if local else None
    if local and not api_key:
        api_key = "unused"
    return openai.OpenAI(
        base_url=base_url, api_key=api_key, http_client=http, timeout=timeout, max_retries=8
    )


class Chat:
    """Sends chat requests at a limited pace and counts what they use. Shared between threads."""

    def __init__(self, client: openai.OpenAI, budget: Budget, per_minute: float | None = None):
        self.client = client
        self.budget = budget
        self._gap = 60 / per_minute if per_minute else 0.0
        self._next = 0.0
        self._lock = threading.Lock()

    def create(self, **request):
        """Returns the reply message and the usage of this call."""
        self.budget.check()
        with self._lock:
            now = time.monotonic()
            start = max(now, self._next)
            self._next = start + self._gap
        time.sleep(max(0.0, start - now))
        try:
            response = self.client.chat.completions.create(**request)
        except openai.RateLimitError as error:
            # The client has already retried. Going on would only fail every remaining case.
            raise BudgetExceeded(f"rate limit of the model server: {error}"[:400]) from error
        used = response.usage
        if used is None:
            raise RuntimeError("The model server returned no token usage.")
        # Some servers leave hidden reasoning out of `completion_tokens`, but bill for it.
        total = getattr(used, "total_tokens", None) or 0
        output = max(used.completion_tokens, total - used.prompt_tokens)
        return response.choices[0].message, self.budget.record(used.prompt_tokens, output)


def parse_tool_call(name: str, arguments: str, call_id: str) -> FunctionCall:
    """Bad JSON becomes a call to a tool that doesn't exist, so the agent sees an error.

    Running the real tool with empty arguments instead could change the sandbox.
    """
    try:
        args = json.loads(arguments or "{}")
    except json.JSONDecodeError:
        args = None
    if not isinstance(args, dict):
        return FunctionCall(function=name + MALFORMED_SUFFIX, args={}, id=call_id)
    return FunctionCall(function=name, args=args, id=call_id)


class MeteredLLM(BasePipelineElement):
    """One instance per case, so `usage` belongs to that case. The budget is shared."""

    def __init__(
        self,
        chat: Chat,
        model: str,
        temperature: float = 0.0,
        max_output_tokens: int = 1024,
    ) -> None:
        self.chat = chat
        self.model = model
        self.name = model
        self.temperature = temperature
        self.max_output_tokens = max_output_tokens
        self.usage = Usage()
        self._extras: dict[str, dict] = {}  # per tool call, returned to the server unchanged

    def query(self, query, runtime, env, messages=(), extra_args=None):
        payload = []
        for message in messages:
            item = dict(_message_to_openai(message, self.model))
            if item["role"] == "developer":  # many compatible servers only know "system"
                item["role"] = "system"
            if item.get("tool_calls"):
                item["tool_calls"] = [
                    {**c, **self._extras.get(c["id"], {})} for c in item["tool_calls"]
                ]
            payload.append(item)
        tools = [_function_to_openai(tool) for tool in runtime.functions.values()]
        reply, call = self.chat.create(
            model=self.model,
            messages=payload,
            tools=tools or openai.NOT_GIVEN,
            temperature=self.temperature,
            max_tokens=self.max_output_tokens,
        )
        self.usage = add(self.usage, call)
        for c in reply.tool_calls or []:
            if extra := getattr(c, "extra_content", None):  # Gemini's thought signatures
                self._extras[c.id] = {"extra_content": extra}
        output = ChatAssistantMessage(
            role="assistant",
            content=[text_content_block_from_string(reply.content or "")],
            tool_calls=[
                parse_tool_call(c.function.name, c.function.arguments, c.id)
                for c in reply.tool_calls or []
            ],
        )
        return query, runtime, env, [*messages, output], extra_args or {}


def build_agent(llm: BasePipelineElement, max_steps: int = 15) -> AgentPipeline:
    agent = AgentPipeline(
        [
            SystemMessage(load_system_message(None)),
            InitQuery(),
            llm,
            ToolsExecutionLoop([ToolsExecutor(), llm], max_iters=max_steps),
        ]
    )
    agent.name = llm.name
    return agent
