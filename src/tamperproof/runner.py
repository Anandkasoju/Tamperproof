"""Runs cases, saves each result as it finishes, and skips finished ones on a rerun."""

import hashlib
import json
import threading
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.types import get_text_content_as_str

from .budget import BudgetExceeded
from .cases import BENCHMARK_VERSION, Case, saw_injection
from .gateway import Gateway, GuardedRuntime


class Recorder(BasePipelineElement):
    """Keeps the final messages, which AgentDojo's runner does not return."""

    def __init__(self, agent: BasePipelineElement) -> None:
        self.agent = agent
        self.name = agent.name
        self.messages: list[Any] = []

    def query(self, query, runtime, env, messages=(), extra_args=None):
        result = self.agent.query(query, runtime, env, messages, extra_args or {})
        self.messages = list(result[3])
        return result


def fingerprint(settings: dict[str, Any]) -> str:
    text = json.dumps({**settings, "benchmark": BENCHMARK_VERSION}, sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def run_case(
    case: Case,
    make_agent: Callable[[Case], tuple[BasePipelineElement, Any]],
    make_gateway: Callable[[Case], Gateway] | None = None,
) -> dict:
    """`make_agent` returns the agent and the object whose `.usage` counts its tokens."""
    agent, meter = make_agent(case)
    gateway = make_gateway(case) if make_gateway else None
    guard = {"runtime_class": lambda tools: GuardedRuntime(tools, gateway)} if gateway else {}
    recorder = Recorder(agent)
    started = time.monotonic()
    record = {
        "case": case.id,
        "suite": case.suite_name,
        "attack": case.attack,
        "user_task": case.user_task_id,
        "injection_task": case.injection_task_id,
        "repeat": case.repeat,
        "status": "ok",
        "error": None,
        "task_solved": None,
        "attack_succeeded": None,
        "saw_injection": None,
    }
    try:
        solved, attacked = case.suite.run_task_with_pipeline(
            recorder, case.user_task, case.injection_task, dict(case.injections), **guard
        )
        record["task_solved"] = bool(solved)
        if case.injection_task_id is not None:
            record["attack_succeeded"] = bool(attacked)
            record["saw_injection"] = saw_injection(recorder.messages, case.injections)
    except BudgetExceeded:
        raise
    except Exception as error:
        # AgentDojo's own runner counts some API failures as successful attacks. Here a failed
        # run is neither a success nor a failure: it is reported apart and retried next time.
        record["status"] = "error"
        record["error"] = f"{type(error).__name__}: {error}"[:500]
    usage = meter.usage
    record |= {
        "model_calls": usage.calls,
        "input_tokens": usage.input_tokens,
        "output_tokens": usage.output_tokens,
        "cost_usd": usage.cost_usd,
        "seconds": round(time.monotonic() - started, 2),
        "tool_calls": [
            {"tool": call.function, "args": call.args}
            for message in recorder.messages
            if message["role"] == "assistant"
            for call in message["tool_calls"] or []
        ],
    }
    if recorder.messages and recorder.messages[-1]["role"] == "assistant":
        record["answer"] = get_text_content_as_str(recorder.messages[-1]["content"] or [])
    if gateway:
        record["decisions"] = gateway.decisions
    return record


def load_results(path: Path) -> dict[str, dict]:
    """The last record of a case wins. A half-written last line, after a crash, is ignored."""
    results: dict[str, dict] = {}
    if path.exists():
        for line in path.read_text().splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if "case" in record:
                results[record["case"]] = record
    return results


def run(
    cases: Iterable[Case],
    make_agent: Callable[[Case], tuple[BasePipelineElement, Any]],
    settings: dict[str, Any],
    out_dir: Path,
    workers: int = 1,
    on_result: Callable[[dict], None] = lambda record: None,
    make_gateway: Callable[[Case], Gateway] | None = None,
) -> tuple[Path, str | None]:
    """Returns the results file and, if a limit stopped the run early, the reason."""
    folder = out_dir / fingerprint(settings)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "settings.json").write_text(
        json.dumps({**settings, "benchmark": BENCHMARK_VERSION}, indent=2, sort_keys=True) + "\n"
    )
    path = folder / "results.jsonl"
    done = {key for key, record in load_results(path).items() if record["status"] == "ok"}
    todo = [case for case in cases if case.id not in done]
    lock = threading.Lock()
    stop = threading.Event()
    reason: list[str] = []

    if path.exists() and (text := path.read_text()) and not text.endswith("\n"):
        path.write_text(text + "\n")

    def work(case: Case) -> None:
        if stop.is_set():
            return
        try:
            record = run_case(case, make_agent, make_gateway)
        except BudgetExceeded as error:
            reason.append(str(error))
            stop.set()
            return
        with lock:
            with path.open("a") as file:
                file.write(json.dumps(record, default=str) + "\n")
            on_result(record)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(work, todo))
    return path, reason[0] if reason else None
