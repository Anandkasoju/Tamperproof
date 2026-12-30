"""Command line: `tamperproof run`, `tamperproof fix` and `tamperproof report`."""

import argparse
import hashlib
import os
import sys
from pathlib import Path

from .agent import MeteredLLM, build_agent, make_client
from .budget import Budget, BudgetExceeded
from .cases import ATTACKS, SUITES, build_cases
from .fixer import OPEN, attacks_from, search_writer, write_rules
from .gateway import Gateway, careful_approver, load_policy
from .proof import proof
from .report import summarise
from .runner import load_results, run
from .scripted import ScriptedAgent
from .writer import ModelWriter

SCRIPTED = ("scripted-safe", "scripted-gullible")


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="tamperproof", description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)

    r = commands.add_parser("run", help="attack an agent in the sandbox")
    r.add_argument("--model", required=True, help=f"model name, or one of {', '.join(SCRIPTED)}")
    r.add_argument("--base-url", help="any OpenAI-compatible endpoint; default is OpenAI")
    r.add_argument("--api-key-env", default="OPENAI_API_KEY", help="variable that holds the key")
    r.add_argument("--suite", action="append", choices=SUITES)
    r.add_argument("--attack", action="append", choices=list(ATTACKS))
    r.add_argument("--sample", type=int, help="task pairs per suite; default is all")
    r.add_argument("--extra-goals", action="store_true", help="add goals AgentDojo lacks")
    r.add_argument("--repeats", type=int, default=1)
    r.add_argument("--seed", type=int, default=0)
    r.add_argument("--temperature", type=float, default=0.0)
    r.add_argument("--max-output-tokens", type=int, default=1024)
    r.add_argument("--workers", type=int, default=1)
    r.add_argument("--max-cost", type=float, help="stop at this many US dollars")
    r.add_argument("--max-tokens", type=int, help="stop at this many tokens in total")
    r.add_argument("--price-in", type=float, default=0.0, help="USD per million input tokens")
    r.add_argument("--price-out", type=float, default=0.0, help="USD per million output tokens")
    r.add_argument("--policy", help="built-in rule set, such as banking-balanced, or a .cedar file")
    r.add_argument(
        "--approver",
        choices=["none", "careful"],
        default="none",
        help="who answers approval requests: nobody, or a simulated person who knows the task",
    )
    r.add_argument("--out", type=Path, default=Path("runs"))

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
        settings |= {
            "base_url": args.base_url,
            "temperature": args.temperature,
            "max_output_tokens": args.max_output_tokens,
        }

        def make_agent(case):
            llm = MeteredLLM(client, args.model, budget, args.temperature, args.max_output_tokens)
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
        writer = ModelWriter(client, args.writer_model, budget)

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
    return 1 if result.still_succeed or result.skipped else 0


if __name__ == "__main__":
    raise SystemExit(main())
