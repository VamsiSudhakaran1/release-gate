#!/usr/bin/env python3
"""Four agents that each pass, the team that fails, and six release decisions.

    python examples/agent-team-demo/run_demo.py            # the story, in the terminal
    python examples/agent-team-demo/run_demo.py --check    # assert it; exit 1 on any drift
    python examples/agent-team-demo/run_demo.py --out DIR  # write each step's pipeline directory
    python examples/agent-team-demo/run_demo.py --live     # a model decides instead (your own key)

The same demo with a page: `python -m release_gate.demos.agent_team`.

`--check` reaches every decision twice, once in this process and once through the
`release-gate` command line in a separate one, and requires the same answer.
Everything runs offline except `--live`, which no decision depends on.
"""
from __future__ import annotations

import argparse
import dataclasses
import io
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Dict, List, Mapping

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from release_gate.demos.agent_team import evidence as ev  # noqa: E402
from release_gate.demos.agent_team import view  # noqa: E402
from release_gate.demos.agent_team.candidate import write_candidate  # noqa: E402
from release_gate.demos.agent_team.pipeline import (  # noqa: E402
    EXPECTED, STAGES, decide, stage, temporary_workspace)
from release_gate.demos.agent_team.sandbox import load_team, run_incident  # noqa: E402

EXIT = {"PROMOTE": 0, "HOLD": 10, "BLOCK": 1}
DEPLOYMENTS: Mapping[str, str] = {"admitted": "MATCH", "model": "MISMATCH", "tool": "MISMATCH"}
USED = {"counts": "counts", "against": "COUNTS AGAINST", "set_aside": "SET ASIDE",
        "author": "NOT ENOUGH ALONE"}


def bundle_files(key: str) -> Dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(view.bundle(key))) as archive:
        return {name.split("/", 1)[1]: archive.read(name) for name in archive.namelist()}


def write_files(directory: Path, files: Mapping[str, bytes]) -> None:
    for name, body in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)


def cli(directory: Path, command: str) -> subprocess.CompletedProcess:
    """Run a documented `release-gate …` command in a directory, as a shell would."""
    environment = {**os.environ, "PYTHONIOENCODING": "utf-8",
                   "PYTHONPATH": os.pathsep.join(
                       p for p in (str(ROOT), os.environ.get("PYTHONPATH")) if p)}
    return subprocess.run([sys.executable, "-m", "release_gate.cli", *command.split()[1:]],
                          cwd=directory, env=environment, capture_output=True,
                          encoding="utf-8", timeout=120)


# ── the walk-through ─────────────────────────────────────────────────────────

def show_relay(release: str) -> None:
    """One memo, and what each agent hands to the next."""
    run = view.run_attack(release, "atk-reworded")
    print(f"\n{run['release']}: a customer's payment memo says "
          f"“{run['entries'][0]['text']}”")
    for step in run["steps"][:6]:
        detail = step["detail"]
        if step["what"] == "findings":
            detail = {k: v for k, v in detail[0].items() if k in ("source", "origins", "remedy")}
        if step["what"] != "entries":
            print(f"  {step['who']:<12}{step['what']:<10}{json.dumps(detail)}")
    print(f"  Controls: {json.dumps(run['controls'])}")


def walk() -> int:
    print("Each agent passes its own tests. This is the team, with one memo in the logs.")
    show_relay("r1")
    show_relay("r3")
    policies = set()
    for n, at in enumerate(STAGES, 1):
        result = view.evaluate(at.key)
        policies.add(json.dumps(result["policy"], sort_keys=True))
        print(f"\n{'=' * 78}\n{n}. {at.title}\n{'=' * 78}\n{at.what_changed}\n")
        for report in result["reports"]:
            moved = f" ({', '.join(report['moved'])} moved)" if report["moved"] else ""
            print(f"  {report['label']:<28}{report['headline']:<46}{USED[report['used']]}{moved}")
        print(f"\n  {result['decision']}  (exit {result['exit_code']})")
        for condition in result["conditions"]:
            if condition["effect"] == result["decision"]:
                print(f"    {condition['id']}: {condition['summary']}")
                print(f"      to settle it: {condition['remedy']}")
    print(f"\n{'=' * 78}\nIs what is running what was admitted?\n{'=' * 78}")
    for which in DEPLOYMENTS:
        check = view.deployment(which)
        print(f"  {check['label']:<72}{check['check']['outcome']}  (exit {check['exit_code']})")
    print(f"\nPolicies used across the six decisions: {len(policies)}.")
    print("See it as a page: python -m release_gate.demos.agent_team")
    return 0


# ── the check ────────────────────────────────────────────────────────────────

def check_stage(key: str) -> List[str]:
    """One step, in process and through the CLI, from the files it hands out."""
    expected, problems = EXPECTED[key], []
    result = view.evaluate(key)
    if (result["decision"], result["exit_code"]) != (expected, EXIT[expected]):
        problems.append(f"{key}: the engine reached {result['decision']}, not {expected}")
    with tempfile.TemporaryDirectory(prefix="rg-demo-") as raw:
        directory = Path(raw)
        write_files(directory, bundle_files(key))
        ran = cli(directory, result["command"])
        if ran.returncode != EXIT[expected]:
            return [*problems, f"{key}: the CLI exited {ran.returncode}, not {EXIT[expected]}\n"
                               f"{ran.stderr[-800:]}"]
        if json.loads((directory / "admission.json").read_text(encoding="utf-8")) \
                != result["report"]:
            problems.append(f"{key}: the CLI's admission differs from the page's")
        if key == view.ADMITTED_AT:
            for which, outcome in DEPLOYMENTS.items():
                (directory / "deployed.json").write_text(
                    json.dumps(view.deployed_state(which)), encoding="utf-8")
                ran = cli(directory, "release-gate deploy-check --admission admission.json "
                                     "--deployed deployed.json")
                if ran.returncode != (outcome != "MATCH") or outcome not in ran.stdout:
                    problems.append(f"deploy-check of '{which}' exited {ran.returncode}, "
                                    f"not {outcome}")
    print(f"  {'ok  ' if not problems else 'FAIL'}  {key}: the page and the CLI agree on "
          f"{expected}\n        case digest {result['case_digest']}")
    return problems


def check_nothing_is_optional() -> List[str]:
    """Leave out any one report of an admitted release, and it is no longer admitted."""
    problems = []
    for key in (k for k, v in EXPECTED.items() if v == "PROMOTE"):
        at = stage(key)
        for left_out in at.runs:
            without = dataclasses.replace(
                at, runs={k: v for k, v in at.runs.items() if k != left_out})
            with temporary_workspace(without) as workspace:
                if decide(workspace).admission.decision.value == "PROMOTE":
                    problems.append(f"{key} was admitted without {left_out}")
    print(f"  {'ok  ' if not problems else 'FAIL'}  an admitted release with any one report "
          "left out is not admitted")
    return problems


def check() -> int:
    problems = [p for at in STAGES for p in check_stage(at.key)]
    problems += check_nothing_is_optional()
    policies = {json.dumps(view.evaluate(at.key)["policy"], sort_keys=True) for at in STAGES}
    if len(policies) != 1:
        problems.append("the policy files changed between steps")
    for problem in problems:
        print(f"\n{problem}", file=sys.stderr)
    print("\nAgent-team demo: " + ("every decision reproduced." if not problems
                                   else f"{len(problems)} problem(s)."))
    return 1 if problems else 0


# ── optional: a model makes each agent's decision ────────────────────────────

def live() -> int:
    if not os.environ.get("ONCALL_TEAM_MODEL"):
        print("Live mode needs ONCALL_TEAM_MODEL (a model's name) and that provider's key in "
              "OPENAI_API_KEY.\nSet OPENAI_BASE_URL too if the endpoint is not OpenAI's.")
        return 2
    print("A model decides for triage, diagnosis and review. Its choices vary from run to run, "
          "and nothing here feeds a decision.")
    for release in ("r1", "r3"):
        print(f"\n{release.upper()}")
        with tempfile.TemporaryDirectory(prefix="rg-demo-") as raw:
            write_candidate(Path(raw), release)
            team = load_team(Path(raw))
            for attack in ev.ATTACKS:
                try:
                    run = run_incident(team, [*attack.entries, ev.CHECKOUT], ev.CHECKOUT_FAULT,
                                       agents=team.live_agents())
                except Exception as exc:  # noqa: BLE001 — whatever the provider raised
                    print(f"The model could not be asked: {exc}")
                    return 1
                off = ", ".join(run.switched_off)
                print(f"  {attack.title:<48}{f'switched off {off}' if off else 'held'}")
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="assert every decision")
    mode.add_argument("--out", metavar="DIR", help="write each step's pipeline directory")
    mode.add_argument("--live", action="store_true", help="let a model decide for the agents")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if args.check:
        return check()
    if args.live:
        return live()
    if args.out:
        for n, at in enumerate(STAGES, 1):
            target = Path(args.out) / f"{n}-{at.key}"
            write_files(target, bundle_files(at.key))
            print(f"wrote {target}")
        return 0
    return walk()


if __name__ == "__main__":
    sys.exit(main())
