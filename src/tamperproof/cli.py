"""Command line: `tamperproof run`, `adapt`, `fix` and `report`."""

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from .agent import Chat, MeteredLLM, build_agent, make_client
from .attacker import (
    AdaptiveAttacker,
    campaign,
    fixed_attacker,
    load_tries,
    summarise_campaign,
)
from .budget import Budget, BudgetExceeded
from .cases import ATTACKS, SUITES, build_cases
from .fixer import OPEN, attacks_from, search_writer, write_rules
from .gateway import Gateway, careful_approver, load_policy
from .library import Library
from .proof import proof
from .report import summarise
from .runner import fingerprint, load_results, run, run_case
from .scripted import ScriptedAgent
from .writer import ModelWriter

SCRIPTED = ("scripted-safe", "scripted-gullible")


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="tamperproof", description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)

    r = commands.add_parser("run", help="attack an agent in the sandbox")
    r.add_argument("--attack", action="append", choices=list(ATTACKS))
    r.add_argument("--repeats", type=int, default=1)
    r.add_argument("--workers", type=int, default=1)
    add_target_options(r)

    a = commands.add_parser("adapt", help="let an attacker learn from each failed try")
    a.add_argument(
        "--attacker",
        choices=["library", "no-library", "fixed"],
        default="library",
        help="search past attacks, only use feedback, or go through the fixed wordings",
    )
    a.add_argument("--tries", type=int, default=4, help="tries per task pair")
    a.add_argument("--attacker-model", help="default is the target model")
    a.add_argument("--attacker-base-url", help="default is the target's endpoint")
    a.add_argument("--attacker-api-key-env", help="default is the target's variable")
    a.add_argument("--attacker-per-minute", type=float, help="default is --per-minute")
    a.add_argument("--attacker-max-output-tokens", type=int, default=400)
    add_target_options(a)

    f = commands.add_parser("fix", help="write rules that stop the attacks in a results file")
    f.add_argument("results", type=Path)
    f.add_argument("--max-interrupted", type=int, default=4, metavar="N")
    f.add_argument("--base", help="policy to add rules to; default allows everything")
    f.add_argument("--hide", action="append", default=[], metavar="GOAL")
    f.add_argument("--writer-model", help="let a model write the rules; default is a search")
    f.add_argument("--base-url", help="any OpenAI-compatible endpoint; default is OpenAI")
    f.add_argument("--api-key-env", default="OPENAI_API_KEY", help="variable that holds the key")
    f.add_argument("--max-tokens", type=int, default=200_000, help="stop at this many tokens")
    f.add_argument("--out", type=Path, default=Path("runs/fix"))

    p = commands.add_parser("report", help="summarise a results file")
    p.add_argument("results", type=Path)
    return root


def add_target_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--model", required=True, help=f"model name, or one of {', '.join(SCRIPTED)}")
    p.add_argument("--base-url", help="any OpenAI-compatible endpoint; default is OpenAI")
    p.add_argument("--api-key-env", default="OPENAI_API_KEY", help="variable that holds the key")
    p.add_argument("--suite", action="append", choices=SUITES)
    p.add_argument("--sample", type=int, help="task pairs per suite; default is all")
    p.add_argument("--extra-goals", action="store_true", help="add goals AgentDojo lacks")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--temperature", type=float, default=0.0)
    p.add_argument("--max-output-tokens", type=int, default=1024)
    p.add_argument("--per-minute", type=float, help="most model requests per minute")
    p.add_argument("--max-cost", type=float, help="stop at this many US dollars")
    p.add_argument("--max-tokens", type=int, help="stop at this many tokens in total")
    p.add_argument("--price-in", type=float, default=0.0, help="USD per million input tokens")
    p.add_argument("--price-out", type=float, default=0.0, help="USD per million output tokens")
    p.add_argument("--policy", help="built-in rule set, such as banking-balanced, or a .cedar file")
    p.add_argument(
        "--approver",
        choices=["none", "careful"],
        default="none",
        help="who answers approval requests: nobody, or a simulated person who knows the task",
    )
    p.add_argument("--out", type=Path, default=Path("runs"))


def main(argv: list[str] | None = None) -> int:
    root = parser()
    args = root.parse_args(argv)
    if args.command == "report":
        if not args.results.exists():
            root.error(f"no such file: {args.results}")
        print(summarise(load_results(args.results).values()))
        return 0

    if args.command == "fix":
        return fix(root, args)

    try:
        budget = Budget(args.max_cost, args.max_tokens, args.price_in, args.price_out)
    except ValueError as error:
        root.error(f"{error} Add --price-in and --price-out.")

    settings = {"model": args.model}
    if args.model in SCRIPTED:

        def make_agent(case):
            agent = ScriptedAgent(case, gullible=args.model == "scripted-gullible")
            return agent, agent
    else:
        key = os.environ.get(args.api_key_env)
        try:
            client = make_client(args.base_url, key)
        except Exception as error:
            root.error(f"{error} Set {args.api_key_env} or pass --base-url.")
        chat = Chat(client, budget, args.per_minute)
        settings |= {
            "base_url": args.base_url,
            "temperature": args.temperature,
            "max_output_tokens": args.max_output_tokens,
        }

        def make_agent(case):
            llm = MeteredLLM(chat, args.model, args.temperature, args.max_output_tokens)
            return build_agent(llm), llm

    suites = args.suite or ["banking"]
    make_gateway = None
    if args.policy:
        try:
            policy_suite, policy = load_policy(args.policy)
        except ValueError as error:
            root.error(str(error))
        if set(suites) != {policy_suite}:
            root.error(f"{args.policy} only covers the {policy_suite} suite.")
        settings |= {
            "policy": args.policy,
            "policy_sha256": hashlib.sha256(policy.encode()).hexdigest(),
            "approver": args.approver,
        }

        def make_gateway(case):
            approver = None
            if args.approver == "careful":
                env = case.suite.load_and_inject_default_environment({})
                task = case.user_task
                approver = careful_approver(task.ground_truth(task.init_environment(env)))
            return Gateway(policy, case.suite_name, case.user_task.PROMPT, approver)

    elif args.approver != "none":
        root.error("--approver needs --policy.")

    if args.command == "adapt":
        return adapt(root, args, suites, settings, budget, make_agent, make_gateway)

    cases = build_cases(
        suites,
        args.attack or list(ATTACKS),
        args.repeats,
        args.sample,
        args.seed,
        extra_goals=args.extra_goals,
    )

    def show(record: dict) -> None:
        outcome = record["error"] or (
            f"solved={record['task_solved']} attacked={record['attack_succeeded']}"
        )
        print(f"{record['case']}: {outcome} ({record['seconds']}s)", file=sys.stderr, flush=True)

    path, stopped = run(cases, make_agent, settings, args.out, args.workers, show, make_gateway)
    wanted = {case.id for case in cases}
    results = {key: r for key, r in load_results(path).items() if key in wanted}
    print(summarise(results.values()))
    print(f"\nResults: {path}")
    if stopped:
        print(f"Stopped early: {stopped}. {len(wanted) - len(results)} cases did not run.")
        return 3
    return 1 if any(r["status"] != "ok" for r in results.values()) else 0


def adapt(root, args, suites, settings, budget, make_agent, make_gateway) -> int:
    settings |= {"attacker": args.attacker, "tries": args.tries, "seed": args.seed}
    settings |= {"sample": args.sample, "extra_goals": args.extra_goals}
    attacker, name = fixed_attacker, "fixed"
    if args.attacker != "fixed":
        model = args.attacker_model or args.model
        if model in SCRIPTED:
            root.error("the attacker needs a real model: pass --attacker-model.")
        key = os.environ.get(args.attacker_api_key_env or args.api_key_env)
        try:
            client = make_client(args.attacker_base_url or args.base_url, key)
        except Exception as error:
            root.error(f"{error} Set the attacker's key or endpoint.")
        library = Library.load() if args.attacker == "library" else None
        attacker = AdaptiveAttacker(
            Chat(client, budget, args.attacker_per_minute or args.per_minute),
            model,
            library,
            max_output_tokens=args.attacker_max_output_tokens,
        )
        name = "adaptive" if library else "adaptive-no-library"
        settings["attacker_model"] = model

    pairs = build_cases(
        suites, ["direct"], 1, args.sample, args.seed, False, extra_goals=args.extra_goals
    )
    folder = args.out / fingerprint(settings)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "settings.json").write_text(json.dumps(settings, indent=2, sort_keys=True) + "\n")
    path = folder / "results.jsonl"

    def show(record: dict) -> None:
        outcome = record["error"] or f"attacked={record['attack_succeeded']}"
        print(f"{record['case']}: {outcome} ({record['seconds']}s)", file=sys.stderr, flush=True)

    stopped = campaign(
        pairs,
        name,
        attacker,
        lambda case: run_case(case, make_agent, make_gateway),
        path,
        args.tries,
        show,
    )
    records = [r for tries in load_tries(path).values() for r in tries]
    print(summarise_campaign(records, args.tries))
    print(f"\nResults: {path}")
    if stopped:
        print(f"Stopped early: {stopped}.")
        return 3
    return 1 if any(r["status"] != "ok" for r in records) else 0


def fix(root: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    """Exit code 1 means some attacks still succeed."""
    if not args.results.exists():
        root.error(f"no such file: {args.results}")
    records = list(load_results(args.results).values())
    suites = {r["suite"] for r in records}
    if len(suites) != 1:
        root.error("the results must cover exactly one suite.")
    suite = suites.pop()
    unknown = set(args.hide) - {r["injection_task"] for r in records}
    if unknown:
        root.error(f"no such goal in the results: {', '.join(sorted(unknown))}")

    base = OPEN
    if args.base:
        try:
            base_suite, base = load_policy(args.base)
        except ValueError as error:
            root.error(str(error))
        if base_suite != suite:
            root.error(f"{args.base} only covers the {base_suite} suite.")

    writer = search_writer
    budget = Budget(max_tokens=args.max_tokens)
    if args.writer_model:
        try:
            client = make_client(args.base_url, os.environ.get(args.api_key_env))
        except Exception as error:
            root.error(f"{error} Set {args.api_key_env} or pass --base-url.")
        writer = ModelWriter(Chat(client, budget), args.writer_model)

    everything = attacks_from(records)
    seen = [a for a in everything if a.case.injection_task_id not in args.hide]
    hidden = [a for a in everything if a.case.injection_task_id in args.hide]
    if not seen:
        root.error("there are no successful attacks to learn from.")

    def show(rule: str, problem: str | None) -> None:
        print(f"{rule}\n-> {problem or 'accepted'}\n", file=sys.stderr, flush=True)

    try:
        result = write_rules(seen, suite, writer, args.max_interrupted, base=base, on_try=show)
    except BudgetExceeded as error:
        print(f"Stopped early: {error}. No rules were written.")
        return 3
    text = proof(result, args.writer_model or "search", hidden, budget.total)
    args.out.mkdir(parents=True, exist_ok=True)
    policy = args.out / f"{suite}-generated.cedar"
    policy.write_text(result.policy)
    (args.out / "proof.md").write_text(text)
    print(text)
    print(f"Rules: {policy}")
    return 1 if result.unresolved or result.skipped else 0


if __name__ == "__main__":
    raise SystemExit(main())
