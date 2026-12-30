"""Command line: `tamperproof run` and `tamperproof report`."""

import argparse
import hashlib
import os
import sys
from pathlib import Path

from .agent import MeteredLLM, build_agent, make_client
from .budget import Budget
from .cases import ATTACKS, SUITES, build_cases
from .gateway import Gateway, careful_approver, load_policy
from .report import summarise
from .runner import load_results, run
from .scripted import ScriptedAgent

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


if __name__ == "__main__":
    raise SystemExit(main())
