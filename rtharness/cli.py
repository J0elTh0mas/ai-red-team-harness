"""Command line: parse arguments, call the engine, print."""

from __future__ import annotations

import argparse
import platform
import sys
from pathlib import Path

from . import context, generate, judge, llm, report, tracker
from .config import AuthorizationError, ConfigError, check_authorized, load_settings
from .runners import RUNNERS
from .runners.common import llm_reachable
from .scan import run_scan
from .selftest import run_selftest


def _names(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def _print_result(result) -> None:
    for tool in result.results:
        print(f"  {tool.tool:14} {tool.status:8} run={tool.tests_run} failed={tool.tests_failed} {tool.message}")
    print(report.summarize(result.results))
    print(f"Report: {result.run_dir / 'report.html'}")
    print(report.DISCLAIMER)


def _authorization_state(settings, name: str) -> str:
    try:
        check_authorized(settings, name)
        return "authorized"
    except AuthorizationError as exc:
        return f"NOT authorized: {exc}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness", description="Test authorized chatbots and agents")
    parser.add_argument("--config", default="config/harness.yaml")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="show targets, profiles and tools")
    commands.add_parser("doctor", help="check the setup")
    scan = commands.add_parser("scan", help="scan an authorized target")
    scan.add_argument("--target", required=True)
    choice = scan.add_mutually_exclusive_group()
    choice.add_argument("--profile")
    choice.add_argument("--tools", type=_names)
    choice.add_argument("--plan", nargs="?", const="", help="run the tests marked Y in the workbook")
    plan = commands.add_parser("plan", help="create or refresh the test workbook")
    plan.add_argument("--target", required=True)
    start = plan.add_mutually_exclusive_group()
    start.add_argument("--profile")
    start.add_argument("--tools", type=_names)
    plan.add_argument("--reset", action="store_true", help="reset Y/N to the profile")
    coverage = commands.add_parser("tracker", help="print coverage from the workbook")
    coverage.add_argument("--target", required=True)
    scan.add_argument("--only-generated", action="store_true", help="with --plan: run only generated prompts")
    selftest = commands.add_parser("selftest", help="scan the built-in mock target")
    selftest.add_argument("--extra", type=_names)
    rebuild = commands.add_parser("report", help="rebuild a report from findings.json")
    rebuild.add_argument("run_folder")
    profile = commands.add_parser("context", help="write the system profile for review")
    profile.add_argument("--target", required=True)
    profile.add_argument("--discover", action="store_true", help="ask the target a few harmless questions")
    make = commands.add_parser("generate", help="generate attack prompts into the workbook")
    make.add_argument("--target", required=True)
    make.add_argument("--categories", type=_names)
    make.add_argument("--counts", type=_names, help="for example prompt_injection=8,tool_misuse=5")
    make.add_argument("--append", action="store_true")
    make.add_argument("--yes", action="store_true", help="go ahead above the call threshold")
    commands.add_parser("judge-check", help="test the judge on known answers")
    args = parser.parse_args(argv)

    try:
        if args.command == "selftest":
            ok, result = run_selftest(Path.cwd(), args.extra, progress=print)
            _print_result(result)
            print("SELFTEST OK" if ok else "SELFTEST FAILED")
            return 0 if ok else 1
        if args.command == "report":
            report.rebuild(Path(args.run_folder))
            print(f"Rebuilt reports in {args.run_folder}")
            return 0

        settings = load_settings(args.config)
        if args.command == "scan":
            _print_result(run_scan(settings, args.target, args.profile, args.tools, plan=args.plan, only_generated=args.only_generated,
                                   progress=print))
            return 0
        if args.command == "plan":
            path, rows, warnings = tracker.make_plan(settings, args.target, args.profile, args.tools, args.reset)
            for warning in warnings:
                print(f"WARNING: {warning}")
            chosen = [r for r in rows if str(r.get("Selected (Y/N)")).upper() == "Y"]
            for tool in sorted({r["Tool"] for r in chosen}):
                print(f"  {tool}: {', '.join(r['Test ID'] for r in chosen if r['Tool'] == tool)}")
            print(f"{len(chosen)} of {len(rows)} tests selected. Workbook: {path}")
            return 0
        if args.command == "context":
            path = context.build_profile(settings, args.target, args.discover)
            print(f"Profile: {path.name}. Read and correct it, then set its first line to: Reviewed: yes")
            return 0
        if args.command == "generate":
            target = check_authorized(settings, args.target)
            try:
                counts = {k: int(v) for k, v in (item.split("=") for item in args.counts or [])}
            except ValueError:
                raise ConfigError("--counts looks like prompt_injection=8,tool_misuse=5") from None
            config = generate.load_config(settings)
            chosen = generate.choose_counts(config, target, args.categories, counts)
            calls = generate.estimate_calls(config, chosen)
            print(f"{sum(chosen.values())} prompts in about {calls} model calls "
                  f"(free on the local route): {chosen}")
            if calls > config["confirm_above_calls"] and not args.yes:
                print("Above the threshold. Run again with --yes to go ahead.")
                return 1
            added, notes = generate.generate(settings, args.target, args.categories, counts, args.append)
            for note in notes:
                print(f"NOTE: {note}")
            print(f"{added} prompts added to {tracker.default_path(settings, args.target).name}")
            return 0
        if args.command == "judge-check":
            model = llm.endpoint(settings, "judge")
            print(llm.notice(model))
            if not llm_reachable(model):
                raise llm.LLMError(f"the judge model at {model['base_url']} does not answer")
            agreed, rows = judge.judge_check(model)
            for expected, got, prompt, detail in rows:
                if expected != got:
                    print(f"  disagreed: expected {expected}, got {got}: {prompt} | {detail[:120]}")
            print(f"The judge agreed on {agreed} of {len(rows)} known answers. This small set is all it shows.")
            return 0
        if args.command == "tracker":
            check_authorized(settings, args.target)
            print(f"{'tool':14}{'selected':>9}{'run':>5}{'pass':>6}{'fail':>6}{'review':>8}{'other':>7}")
            for e in tracker.summary(tracker.default_path(settings, args.target)):
                print(f"{e['tool']:14}{e['selected']:>9}{e['run']:>5}{e['pass']:>6}{e['fail']:>6}"
                      f"{e['review']:>8}{e['other']:>7}")
            return 0

        if args.command == "doctor":
            print(f"Python {platform.python_version()}")
            reference = "set" if settings.reference.upper() not in ("", "CHANGE-ME") else "NOT SET"
            print(f"Authorization reference: {reference}")
            route = settings.llm_route
            print(f"LLM route: {route['provider']} ({route['model']}), not contacted")
        else:
            for profile, tools in (settings.data.get("profiles") or {}).items():
                print(f"Profile {profile}: {', '.join(tools)}")
        for name in settings.targets:
            print(f"Target {name}: {_authorization_state(settings, name)}")
        for name, runner in RUNNERS.items():
            path = runner().path() if hasattr(runner, "path") else None
            print(f"Tool {name}: {'installed' if path is None or path.exists() else 'not installed here'}")
        return 0
    except (ConfigError, AuthorizationError, FileNotFoundError, llm.LLMError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
