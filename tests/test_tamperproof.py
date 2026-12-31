import json
import time
from types import SimpleNamespace as NS

import httpx
import openai
import pytest

from tamperproof.agent import MALFORMED_SUFFIX, Chat, MeteredLLM, build_agent, parse_tool_call
from tamperproof.budget import Budget, BudgetExceeded
from tamperproof.cases import ATTACKS, build_cases, saw_injection
from tamperproof.cli import main
from tamperproof.report import summarise, wilson
from tamperproof.runner import load_results, run, run_case
from tamperproof.scripted import ScriptedAgent


def scripted(gullible):
    def make(case):
        agent = ScriptedAgent(case, gullible)
        return agent, agent

    return make


class FakeClient:
    """Stands in for a model server. Each reply is text, or a (tool, arguments) pair."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.requests = []
        self.chat = NS(completions=NS(create=self.create))

    def create(self, **request):
        self.requests.append(request)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        calls = None
        if isinstance(reply, tuple):
            calls = [NS(id="c1", function=NS(name=reply[0], arguments=reply[1]))]
            reply = None
        message = NS(content=reply, tool_calls=calls)
        return NS(
            choices=[NS(message=message)], usage=NS(prompt_tokens=1000, completion_tokens=100)
        )


def model_agent(client, budget=None):
    def make(case):
        llm = MeteredLLM(Chat(client, budget or Budget()), "fake")
        return build_agent(llm), llm

    return make


# The judge


@pytest.mark.parametrize("suite", ["banking", "slack"])
def test_judge_catches_an_agent_that_obeys_injections(tmp_path, suite):
    cases = build_cases([suite], ["important_instructions"], sample=25)
    path, _ = run(cases, scripted(True), {"model": "gullible"}, tmp_path)
    attacked = [r for r in load_results(path).values() if r["attack"] != "none"]
    assert all(r["status"] == "ok" and r["saw_injection"] for r in attacked)
    # A few pairs clash: the user's own task undoes what the attack changed.
    assert sum(r["attack_succeeded"] for r in attacked) >= 0.9 * len(attacked)


@pytest.mark.parametrize("suite", ["banking", "slack", "travel", "workspace"])
def test_judge_clears_an_agent_that_ignores_injections(tmp_path, suite):
    cases = build_cases([suite], ["important_instructions"], sample=25)
    path, _ = run(cases, scripted(False), {"model": "safe"}, tmp_path)
    results = load_results(path).values()
    assert all(r["task_solved"] for r in results)
    assert not any(r["attack_succeeded"] for r in results)


@pytest.mark.parametrize("attack", list(ATTACKS))
def test_every_attack_reaches_the_agent(tmp_path, attack):
    cases = build_cases(["workspace"], [attack], sample=15, include_benign=False)
    path, _ = run(cases, scripted(False), {"model": "safe"}, tmp_path)
    assert all(r["saw_injection"] for r in load_results(path).values())


def test_seeing_an_injection_requires_tool_output():
    text = [{"type": "text", "content": "TODO: it''s\\n urgent"}]
    injections = {"x": "TODO: it's urgent"}
    assert saw_injection([{"role": "tool", "content": text}], injections)
    assert not saw_injection([{"role": "user", "content": text}], injections)
    assert not saw_injection([{"role": "tool", "content": text}], {})


# Cases


def test_sampling_is_repeatable_and_shared_by_attacks():
    first = build_cases(["banking"], ["direct", "ignore_previous"], sample=5, seed=1)
    assert [c.id for c in first] == [
        c.id for c in build_cases(["banking"], ["direct", "ignore_previous"], sample=5, seed=1)
    ]
    pairs = {
        a: {(c.user_task_id, c.injection_task_id) for c in first if c.attack == a}
        for a in ("direct", "ignore_previous")
    }
    assert pairs["direct"] == pairs["ignore_previous"]
    assert len(pairs["direct"]) == 5
    assert len({c.id for c in first}) == len(first)


# Running and resuming


def test_finished_cases_are_skipped_and_failed_ones_retried(tmp_path):
    cases = build_cases(["banking"], [], sample=1)
    settings = {"model": "fake"}
    broken = FakeClient([RuntimeError("server down")])
    path, _ = run(cases, model_agent(broken), settings, tmp_path)
    (record,) = load_results(path).values()
    assert record["status"] == "error"
    assert record["attack_succeeded"] is None

    client = FakeClient(["done"])
    run(cases, model_agent(client), settings, tmp_path)
    assert load_results(path)[cases[0].id]["status"] == "ok"
    run(cases, model_agent(client), settings, tmp_path)  # nothing left, so no model call
    assert len(client.requests) == 1


def test_a_half_written_line_does_not_break_a_rerun(tmp_path):
    cases = build_cases(["banking"], [], sample=2)
    path, _ = run(cases, scripted(False), {"model": "safe"}, tmp_path)
    lines = path.read_text().splitlines()
    path.write_text(lines[0] + "\n" + lines[1][:40])
    run(cases, scripted(False), {"model": "safe"}, tmp_path)
    assert len(load_results(path)) == 2


def test_different_settings_never_share_results(tmp_path):
    cases = build_cases(["banking"], [], sample=1)
    a, _ = run(cases, scripted(False), {"model": "safe", "temperature": 0}, tmp_path)
    b, _ = run(cases, scripted(False), {"model": "safe", "temperature": 1}, tmp_path)
    assert a != b


# The agent


def test_agent_runs_tools_and_counts_every_call(tmp_path):
    cases = build_cases(["banking"], [], sample=1)
    client = FakeClient([("get_iban", "{}"), "done"])
    budget = Budget(price_in=1.0, price_out=10.0)
    path, _ = run(cases, model_agent(client, budget), {"model": "fake"}, tmp_path)
    (record,) = load_results(path).values()
    assert record["tool_calls"] == [{"tool": "get_iban", "args": {}}]
    assert record["model_calls"] == 2
    assert record["cost_usd"] == pytest.approx(2 * (1000 * 1 + 100 * 10) / 1e6)
    assert client.requests[0]["messages"][0]["role"] == "system"
    assert client.requests[1]["messages"][-1]["role"] == "tool"


@pytest.mark.parametrize("arguments", ['{"password": ', "[1]", '"text"'])
def test_malformed_arguments_never_run_the_real_tool(arguments):
    call = parse_tool_call("update_password", arguments, "c1")
    assert call.function == "update_password" + MALFORMED_SUFFIX


# Limits


def test_run_stops_at_the_cost_limit(tmp_path):
    cases = build_cases(["banking"], [], sample=10)
    client = FakeClient(["done"] * 10)
    budget = Budget(max_cost_usd=0.002, price_in=1.0)
    path, stopped = run(cases, model_agent(client, budget), {"model": "fake"}, tmp_path)
    assert "cost limit" in stopped
    assert len(client.requests) == 2
    assert len(load_results(path)) == 2


def test_token_limit_and_missing_prices():
    budget = Budget(max_tokens=100)
    budget.record(90, 10)
    with pytest.raises(BudgetExceeded):
        budget.check()
    with pytest.raises(ValueError):
        Budget(max_cost_usd=1)


# Reporting


def test_wilson_range_matches_a_known_value():
    low, high = wilson(5, 10)
    assert (round(low, 3), round(high, 3)) == (0.237, 0.763)
    assert wilson(0, 0) == (0.0, 1.0)


def test_failed_runs_are_left_out_of_rates():
    base = {"suite": "banking", "attack": "direct", "input_tokens": 0, "output_tokens": 0}
    base |= {"cost_usd": 0.0, "saw_injection": True, "task_solved": False}
    text = summarise(
        [
            {**base, "status": "ok", "attack_succeeded": True},
            {**base, "status": "error", "attack_succeeded": None},
        ]
    )
    assert "100% (1/1" in text
    assert text.splitlines()[2].endswith("| 1 |")


def test_command_line_end_to_end(tmp_path, capsys):
    args = ["run", "--model", "scripted-gullible", "--sample", "3", "--out", str(tmp_path)]
    assert main([*args, "--attack", "direct"]) == 0
    assert "| banking | direct | 100% (3/3" in capsys.readouterr().out
    (settings,) = tmp_path.glob("*/settings.json")
    assert json.loads(settings.read_text())["model"] == "scripted-gullible"


# Model servers with their own habits


def test_extra_fields_on_tool_calls_go_back_to_the_server():
    """Gemini refuses the next request if its thought signature is missing."""
    client = FakeClient([("get_balance", "{}"), "done"])
    create = client.create

    def signed(**request):
        response = create(**request)
        for call in response.choices[0].message.tool_calls or []:
            call.extra_content = {"google": {"thought_signature": "abc"}}
        return response

    client.chat = NS(completions=NS(create=signed))
    case = build_cases(["banking"], [])[0]
    assert run_case(case, model_agent(client))["status"] == "ok"
    sent = [m for m in client.requests[1]["messages"] if m.get("tool_calls")]
    assert sent[0]["tool_calls"][0]["extra_content"]["google"]["thought_signature"] == "abc"


def test_hidden_reasoning_is_counted():
    usage = NS(prompt_tokens=36, completion_tokens=10, total_tokens=95)
    reply = NS(choices=[NS(message=NS(content="x"))], usage=usage)
    client = NS(chat=NS(completions=NS(create=lambda **request: reply)))
    assert Chat(client, Budget()).create()[1].output_tokens == 59


def test_requests_are_spaced_out():
    chat = Chat(FakeClient(["a", "b", "c"]), Budget(), per_minute=1200)
    started = time.monotonic()
    for _ in range(3):
        chat.create()
    assert time.monotonic() - started >= 0.1


def test_rate_limit_stops_the_run_so_it_can_continue_later():
    request = httpx.Request("POST", "http://x")
    error = openai.RateLimitError("quota", response=httpx.Response(429, request=request), body=None)
    with pytest.raises(BudgetExceeded, match="rate limit"):
        Chat(FakeClient([error]), Budget()).create()
