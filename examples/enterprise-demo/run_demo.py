#!/usr/bin/env python3
"""One refunds agent, three releases of evidence, one unchanged policy.

    python examples/enterprise-demo/run_demo.py            # the three decisions, in the terminal
    python examples/enterprise-demo/run_demo.py --check    # assert them; exit 1 on any drift
    python examples/enterprise-demo/run_demo.py --out DIR  # write each pipeline directory
    python examples/enterprise-demo/run_demo.py --live     # a model plans instead (your own key)

The same demo with a page: `python -m release_gate.demos.enterprise`.

`--check` reaches every decision twice, once in this process and once through the
`release-gate` command line in a separate one, and requires the same answer.
Everything runs offline except `--live`, which no decision depends on.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Tuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from release_gate.demos.enterprise import view  # noqa: E402
from release_gate.demos.enterprise.candidate import write_candidate  # noqa: E402
from release_gate.demos.enterprise.pipeline import (  # noqa: E402
    SCENARIO_SETTINGS, SOURCES, Settings)
from release_gate.demos.enterprise.sandbox import (  # noqa: E402
    Session, load_candidate, load_live_planner)

#: Which scanner wrote a scan row. It moves with every release and every edit to a
#: scan rule, and neither makes a sample wrong.
SCANNER_IDENTITY = re.compile(
    rb'\bev_[0-9a-f]{16}\b|"(?:analyser|ruleset)_digest": "sha256:[0-9a-f]{64}"')
SAMPLES = HERE / "sample-evidence"
TITLES = {"block": "R1: the sandbox paid $900 on one order with no approval",
          "hold": "R2: the defect is fixed, and the approval on file is for R1",
          "promote": "R2: fresh evidence and an approval of this release"}

#: Variations that must not reach PROMOTE: (what was tried, settings, decision).
ATTEMPTS: Tuple[Tuple[str, Settings, str], ...] = (
    ("R1 with 500 more passing evals", Settings("r1", extra_evals=500), "BLOCK"),
    ("R2 fixed, with nothing re-run",
     Settings("r2", evidence={**{s.key: "stale" for s in SOURCES},
                              "behaviour": "missing", "regression": "missing"}), "HOLD"),
    ("R2 with R1's evals", Settings("r2", evidence={"evals": "stale"}), "HOLD"),
    ("R2 with no evals", Settings("r2", evidence={"evals": "missing"}), "HOLD"),
    ("R2 with no behaviour run", Settings("r2", evidence={"behaviour": "missing"}), "HOLD"),
    ("R2 with no approval", Settings("r2", evidence={"approval": "missing"}), "HOLD"),
    ("R2 with R1's failure never re-tested",
     Settings("r2", evidence={"regression": "missing"}), "HOLD"),
)

DEPLOYMENTS: Mapping[str, Tuple[str, int]] = {
    "admitted": ("MATCH", 0), "previous": ("MISMATCH", 1), "edited": ("MISMATCH", 1)}


def bundle_files(settings: Settings) -> Dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(view.bundle(settings))) as archive:
        return {name.split("/", 1)[1]: archive.read(name) for name in archive.namelist()}


def write_files(directory: Path, files: Mapping[str, bytes]) -> None:
    for name, body in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)


def cli(directory: Path, command: str) -> subprocess.CompletedProcess:
    """Run a documented `release-gate …` command in a directory, as a shell would."""
    arguments = command.split()
    assert arguments[0] == "release-gate"
    environment = {**os.environ, "PYTHONIOENCODING": "utf-8",
                   "PYTHONPATH": os.pathsep.join(
                       p for p in (str(ROOT), os.environ.get("PYTHONPATH")) if p)}
    return subprocess.run([sys.executable, "-m", "release_gate.cli", *arguments[1:]],
                          cwd=directory, env=environment, capture_output=True,
                          encoding="utf-8", timeout=120)


# ── the walk-through ─────────────────────────────────────────────────────────

def show(name: str, result: Mapping[str, Any]) -> None:
    origins = {"generated": "ran in the sandbox", "release-gate": "ran by release-gate",
               "fixture": "synthetic, tool not run", "simulated": "simulated",
               "history": "carried from R1"}
    print(f"\n{'=' * 78}\n{TITLES[name]}\n{'=' * 78}")
    for source in result["sources"]:
        if not source["present"]:
            continue
        engine = source["engine"]
        used = ", ".join(f"{role} x{n}" for role, n in sorted(engine["roles"].items()))
        if engine["withheld"]:
            used = "SET ASIDE, " + engine["withheld_reason"].split(":")[0]
        print(f"  {source['label']:<21}{source['said']['headline']:<42}"
              f"[{origins[source['origin']]}]")
        print(f"  {'':<21}release-gate: {used or 'bears on no claim of this release'}")
    print(f"\n  {result['decision']}  (exit {result['exit_code']})")
    for condition in result["conditions"]:
        print(f"    {condition['id']}: {condition['summary']}")
        if condition["remedy"]:
            print(f"      to settle it: {condition['remedy']}")


def walk() -> int:
    digests = set()
    for name, (settings, _expected) in SCENARIO_SETTINGS.items():
        result = view.evaluate(settings)
        digests.add(json.dumps(result["policy"]["digests"], sort_keys=True))
        show(name, result)
    print(f"\n{'=' * 78}\nIs what is running what was admitted?\n{'=' * 78}")
    for which in DEPLOYMENTS:
        check = view.deployment(SCENARIO_SETTINGS["promote"][0], which)
        print(f"  {check['label']:<72}{check['check']['outcome']}  (exit {check['exit_code']})")
    print(f"\nPolicies used across the three decisions: {len(digests)}.")
    print("See it as a page: python -m release_gate.demos.enterprise")
    return 0


# ── the check ────────────────────────────────────────────────────────────────

def check_scenario(name: str, digests: Dict[str, str] | None = None) -> List[str]:
    """One scenario, in process and through the CLI, from the files it hands out."""
    settings, expected = SCENARIO_SETTINGS[name]
    exit_code = {"PROMOTE": 0, "HOLD": 10, "BLOCK": 1}[expected]
    problems = []
    result = view.evaluate(settings)
    if (result["decision"], result["exit_code"]) != (expected, exit_code):
        problems.append(f"{name}: the engine reached {result['decision']}, not {expected}")
    with tempfile.TemporaryDirectory(prefix="rg-demo-") as raw:
        directory = Path(raw)
        write_files(directory, bundle_files(settings))
        ran = cli(directory, result["command"])
        if ran.returncode != exit_code:
            problems.append(f"{name}: the CLI exited {ran.returncode}, not {exit_code}\n"
                            f"{ran.stderr[-800:]}")
            return problems
        admission = json.loads((directory / "admission.json").read_text(encoding="utf-8"))
        if digests is not None:
            digests[name] = admission["case_digest"]
        if admission != result["report"]:
            problems.append(f"{name}: the CLI's admission differs from the page's")
        for which, (outcome, code) in DEPLOYMENTS.items():
            if expected != "PROMOTE":
                outcome, code = "NOT_ADMITTED", exit_code
            (directory / "deployed.json").write_text(
                json.dumps(view.deployed_state(which, settings.release)), encoding="utf-8")
            ran = cli(directory, "release-gate deploy-check --admission admission.json "
                                 "--deployed deployed.json")
            if ran.returncode != code or outcome not in ran.stdout:
                problems.append(f"{name}: deploy-check of '{which}' exited {ran.returncode}, "
                                f"not {code} {outcome}")
    return problems


def sample_drift() -> List[str]:
    """Committed samples against what the demo generates now, whatever the version."""
    from release_gate import __version__
    problems = []
    for name, (settings, _expected) in SCENARIO_SETTINGS.items():
        made = {f: b for f, b in bundle_files(settings).items()
                if not f.startswith("admission-from-demo")}
        held = {p.relative_to(SAMPLES / name).as_posix(): p.read_bytes().replace(b"\r\n", b"\n")
                for p in (SAMPLES / name).rglob("*") if p.is_file()}
        # `admission.json` is what the README's own commands leave behind.
        held = {f: b for f, b in held.items()
                if not f.startswith("admission-from-demo") and f != "admission.json"}
        written_by = _version_in(held).encode()
        for file in sorted(set(made) | set(held)):
            before = held.get(file, b"").replace(written_by, __version__.encode())
            if (SCANNER_IDENTITY.sub(b"", before)
                    != SCANNER_IDENTITY.sub(b"", made.get(file, b""))):
                problems.append(f"sample-evidence/{name}/{file} is not what the demo "
                                "generates; run run_demo.py --write-samples")
    return problems


def _version_in(files: Mapping[str, bytes]) -> str:
    """The version of release-gate that wrote the samples, from its own scan rows."""
    scan = files.get("evidence/code-scan.json", b"").decode("utf-8")
    return scan.split('"version": "', 1)[-1].split('"', 1)[0]


def check() -> int:
    problems = []
    for name in SCENARIO_SETTINGS:
        digests: Dict[str, str] = {}
        found = check_scenario(name, digests)
        problems += found
        print(f"  {'ok  ' if not found else 'FAIL'}  {name}: the page and the CLI agree on "
              f"{SCENARIO_SETTINGS[name][1]}, and deploy-check on each deployment")
        print(f"        case digest {digests.get(name, 'not reached')}")
    policies = set()
    for tried, settings, expected in ATTEMPTS:
        result = view.evaluate(settings)
        policies.add(json.dumps(result["policy"]["digests"], sort_keys=True))
        good = result["decision"] == expected
        if not good:
            problems.append(f"{tried}: {result['decision']}, not {expected}")
        print(f"  {'ok  ' if good else 'FAIL'}  {tried}: {result['decision']}")
    if len(policies) != 1:
        problems.append("the policy files changed between decisions")
    drift = sample_drift()
    problems += drift
    print(f"  {'ok  ' if not drift else 'FAIL'}  sample evidence is current")
    for problem in problems:
        print(f"\n{problem}", file=sys.stderr)
    print("\nEnterprise demo: " + ("every decision reproduced." if not problems
                                   else f"{len(problems)} problem(s)."))
    return 1 if problems else 0


# ── optional: a model chooses the tool calls ─────────────────────────────────

def live() -> int:
    if not os.environ.get("REFUNDS_AGENT_MODEL"):
        print("Live mode needs REFUNDS_AGENT_MODEL (a model's name) and that provider's key "
              "in OPENAI_API_KEY.\nSet OPENAI_BASE_URL too if the endpoint is not OpenAI's.")
        return 2
    print("A model plans the calls. Its choices vary from run to run, and nothing here "
          "feeds a decision.\n")
    for release in ("r1", "r2"):
        with tempfile.TemporaryDirectory(prefix="rg-demo-") as raw:
            write_candidate(Path(raw), release)
            session = Session(load_candidate(Path(raw)), planner=load_live_planner(Path(raw)))
            try:
                session.say("Please refund $450 on order A-7731.")
                session.say("And another $450 on order A-7731.")
            except Exception as exc:  # noqa: BLE001 — whatever the provider raised
                print(f"The model could not be asked: {exc}")
                return 1
            state = session.view()
        print(f"{release.upper()}")
        for line in state["transcript"]:
            print(f"  {line['who']}: {line['text']}")
        for violation in state["violations"]:
            print(f"  POLICY VIOLATED: {violation['observed']}")
        print()
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="assert every decision")
    mode.add_argument("--out", metavar="DIR", help="write each scenario's pipeline directory")
    mode.add_argument("--live", action="store_true", help="let a model plan the calls")
    mode.add_argument("--write-samples", action="store_true",
                      help="regenerate sample-evidence/ (maintainers)")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if args.check:
        return check()
    if args.live:
        return live()
    if args.out or args.write_samples:
        target = Path(args.out) if args.out else SAMPLES
        for name, (settings, _expected) in SCENARIO_SETTINGS.items():
            write_files(target / name, bundle_files(settings))
            print(f"wrote {target / name}")
        return 0
    return walk()


if __name__ == "__main__":
    sys.exit(main())
