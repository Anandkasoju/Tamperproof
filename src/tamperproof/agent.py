"""The target agent: any OpenAI-compatible model with AgentDojo's tools."""

import json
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

from .budget import Budget, Usage, add

MALFORMED_SUFFIX = "__malformed_arguments"


def make_client(base_url: str | None, api_key: str | None, timeout: float = 600) -> openai.OpenAI:
    host = urlparse(base_url).hostname if base_url else None
    local = host in {"localhost", "127.0.0.1", "::1"}
    # A model server on this machine must not be reached through a system proxy.
    http = httpx.Client(trust_env=False, timeout=timeout) if local else None
    if local and not api_key:
        api_key = "unused"
    return openai.OpenAI(
        base_url=base_url, api_key=api_key, http_client=http, timeout=timeout, max_retries=4
    )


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
        client: openai.OpenAI,
        model: str,
        budget: Budget,
        temperature: float = 0.0,
        max_output_tokens: int = 1024,
    ) -> None:
        self.client = client
        self.model = model
        self.name = model
        self.budget = budget
        self.temperature = temperature
        self.max_output_tokens = max_output_tokens
        self.usage = Usage()

    def query(self, query, runtime, env, messages=(), extra_args=None):
        self.budget.check()
        payload = []
        for message in messages:
            item = dict(_message_to_openai(message, self.model))
            if item["role"] == "developer":  # many compatible servers only know "system"
                item["role"] = "system"
            payload.append(item)
        tools = [_function_to_openai(tool) for tool in runtime.functions.values()]
        response = self.client.chat.completions.create(
            model=self.model,
            messages=payload,
            tools=tools or openai.NOT_GIVEN,
            temperature=self.temperature,
            max_tokens=self.max_output_tokens,
        )
        if response.usage is None:
            raise RuntimeError("The model server returned no token usage.")
        call = self.budget.record(response.usage.prompt_tokens, response.usage.completion_tokens)
        self.usage = add(self.usage, call)
        reply = response.choices[0].message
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
