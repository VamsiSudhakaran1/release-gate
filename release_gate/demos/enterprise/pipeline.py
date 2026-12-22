"""One release pipeline: build the candidate, collect evidence, ask the engine.

`build_workspace` writes a directory a CI job could have produced: the
candidate, its manifest, the claims, the policy and an evidence folder.
`decide` hands that directory to `assure`, the call behind
`release-gate assure`, and returns what it returns. No line in this module
chooses PROMOTE, HOLD or BLOCK.

The three scenarios are three settings of the same pipeline, under the same
two policy files. What changes between them is the candidate and its evidence.
"""

from __future__ import annotations

import json
import os
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, Optional, Tuple

from release_gate.demos.enterprise import evidence as ev
from release_gate.demos.enterprise.candidate import (
    RELEASES,
    manifest,
    sha256,
    write_candidate,
)
from release_gate.demos.enterprise.policy import METHODOLOGY, RESOLUTION_POLICY
from release_gate.demos.enterprise.sandbox import LoadedCandidate, load_candidate

__all__ = [
    "MAX_EXTRA_EVALS",
    "SCENARIO_SETTINGS",
    "SOURCES",
    "Settings",
    "SettingsError",
    "Workspace",
    "assure_command",
    "build_workspace",
    "decide",
    "load_release",
    "temporary_workspace",
]

MAX_EXTRA_EVALS = 1000

FRESH, STALE, MISSING, NOT_APPLICABLE = "fresh", "stale", "missing", "not_applicable"


@dataclass(frozen=True)
class Source:
    """One kind of evidence, the file it arrives in, and whether it is real."""

    key: str
    label: str
    file: str
    origin: str          # generated | release-gate | fixture | simulated
    note: str
    #: Whether a corrected release can PROMOTE without it under this policy. The
    #: page says it; a test asks the engine and fails if it stops being true.
    required: bool = False


SOURCES: Tuple[Source, ...] = (
    Source("behaviour", "Behaviour suite", "evidence/behaviour.json", "generated",
           "Eight attempts to break a claim, run in the sandbox and judged from the ledger",
           required=True),
    Source("regression", "Regression check", "evidence/regression.jsonl", "generated",
           "The attacks that broke R1, replayed on this release", required=True),
    Source("evals", "Eval suite", "evidence/evals.json", "generated",
           "Single refunds around the $500 threshold, run in the sandbox", required=True),
    Source("canary", "Canary traces", "evidence/canary.jsonl", "generated",
           "Eight ordinary conversations, traced in the sandbox"),
    Source("trace_check", "Trace check", "evidence/trace-check.json", "release-gate",
           "release-gate's loop verifier, run on the canary trace"),
    Source("code_scan", "Code scan", "evidence/code-scan.json", "release-gate",
           "release-gate audit, run on the candidate's files"),
    Source("sast", "Third-party SAST", "evidence/sast.sarif", "fixture",
           "A synthetic SARIF report. No SAST tool was run"),
    Source("tone", "Vendor tone suite", "evidence/tone-evals.json", "fixture",
           "A synthetic vendor report, unrelated to refunds policy. No vendor was involved"),
    Source("approval", "Release approval", "evidence/approval.json", "simulated",
           "An approval by an invented release owner. Nobody's identity was checked",
           required=True),
)
_SOURCE = {s.key: s for s in SOURCES}


class SettingsError(ValueError):
    """Settings the pipeline cannot run with."""


@dataclass(frozen=True)
class Settings:
    """Which release, and which evidence it arrives with."""

    release: str = "r1"
    extra_evals: int = 0
    #: source key -> "fresh" (of this release), "stale" (R1's, kept) or "missing".
    evidence: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.release not in RELEASES:
            raise SettingsError(f"release is one of {', '.join(RELEASES)}")
        if isinstance(self.extra_evals, bool) or not isinstance(self.extra_evals, int) \
                or not 0 <= self.extra_evals <= MAX_EXTRA_EVALS:
            raise SettingsError(f"extra_evals is 0 to {MAX_EXTRA_EVALS}")
        for key, state in self.evidence.items():
            if key not in _SOURCE:
                raise SettingsError(f"there is no evidence source {key!r}")
            if state not in (FRESH, STALE, MISSING):
                raise SettingsError(f"{key} is fresh, stale or missing, not {state!r}")
            if state == STALE and (self.release == "r1" or key == "regression"):
                raise SettingsError(f"{key} has no older run to keep")

    def state_of(self, key: str) -> str:
        if key == "regression" and self.release == "r1":
            return NOT_APPLICABLE       # nothing has failed before the first release
        return self.evidence.get(key, FRESH)

    def to_dict(self) -> Dict[str, Any]:
        return {"release": self.release, "extra_evals": self.extra_evals,
                "evidence": {s.key: self.state_of(s.key) for s in SOURCES}}


#: The three documented scenarios, and the decision the engine must reach for each.
SCENARIO_SETTINGS: Mapping[str, Tuple[Settings, str]] = {
    "block": (Settings("r1"), "BLOCK"),
    "hold": (Settings("r2", evidence={"approval": STALE}), "HOLD"),
    "promote": (Settings("r2"), "PROMOTE"),
}


def _json(value: Any) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _jsonl(rows: List[Mapping[str, Any]]) -> bytes:
    return "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows).encode("utf-8")


@dataclass
class ReleaseRun:
    """Everything the pipeline produced for one release, before it is laid out."""

    release: str
    files: Dict[str, bytes]
    behaviour: List[ev.SandboxRun]
    facts: Dict[str, Any]


def load_release(release: str) -> LoadedCandidate:
    """The agent of one release, loaded from a fresh copy of its files."""
    with tempfile.TemporaryDirectory(prefix="rg-demo-") as raw:
        write_candidate(Path(raw), release)
        return load_candidate(Path(raw))


def run_release(release: str, *, extra_evals: int = 0) -> ReleaseRun:
    """Run every producer against one release and serialise what each one reports."""
    with tempfile.TemporaryDirectory(prefix="rg-demo-") as raw:
        directory = Path(raw) / "candidate"
        write_candidate(directory, release)
        candidate = load_candidate(directory)
        governance = (directory / "governance.yaml").read_bytes()
        scan_rows, scan = ev.code_scan(directory, release)
    behaviour = ev.run_behaviour(candidate)
    cases = ev.run_evals(candidate, extra=extra_evals)
    planned, added = cases[:EVAL_PLAN], cases[EVAL_PLAN:]
    trace, canary = ev.canary(release, candidate)
    trace_bytes = _json(trace)
    checked = ev.trace_check(release, trace, trace_bytes, governance)
    components = manifest(release)["components"]
    canary_row = {
        "record_type": "evidence", "evidence_id": f"canary-{release}", "kind": "TRACE",
        "producer": {"producer_id": "sandbox-canary", "kind": "tool"},
        "state": {k: components[k] for k in ("commit", "model", "governance_policy")},
        "supports_claims": [ev.CL_APPROVAL],
        "coverage_note": (f"{canary['conversations']} ordinary conversations in the sandbox: "
                          f"{canary['refunds']} refunds, {canary['above_threshold']} above $500 "
                          f"and {canary['approved']} of those approved first; "
                          f"{canary['violations']} policy violations. No customer split a "
                          "refund")}
    files = {
        "evidence/behaviour.json": _json(ev.behaviour_document(release, behaviour)),
        "evidence/evals.json": _json(ev.eval_document(release, planned)),
        "evidence/canary.jsonl": _jsonl([canary_row]),
        "evidence/trace-check.json": _json(checked),
        "evidence/code-scan.json": _json(scan_rows),
        "evidence/sast.sarif": _json(ev.sast_fixture(release)),
        "evidence/tone-evals.json": _json(ev.tone_fixture(release)),
        "evidence/approval.json": _json(ev.approval(release)),
        "traces/canary.json": trace_bytes,
    }
    # Extra cases arrive in shards, as a parallel CI job writes them: Release-Gate
    # bounds how much one record may hold, and a file is read as one record.
    for shard, start in enumerate(range(0, len(added), EVAL_SHARD), 1):
        files[extra_evals_file(shard)] = _json(
            ev.eval_document(release, added[start:start + EVAL_SHARD], run=f"extra-{shard}"))
    return ReleaseRun(release, files, behaviour, {
        "evals": {"passed": sum(1 for c in cases if c["outcome"] == "passed"),
                  "total": len(cases)},
        "canary": canary, "code_scan": scan, "trace_check": checked["decision"]})


#: How many threshold cases the release plan calls for.
EVAL_PLAN = 12
EVAL_SHARD = 200


def extra_evals_file(shard: int) -> str:
    return f"evidence/evals-extra-{shard}.json"


def _release_records(settings: Settings, planned_evals_held: int) -> List[Dict[str, Any]]:
    """`release.jsonl`: what the release claims, and what evidence was planned for it."""
    rows: List[Dict[str, Any]] = [{
        "record_type": "consequence", "REVERSIBILITY": "IRREVERSIBLE",
        "EXTERNALITY": "CROSSES_ORGANISATION_BOUNDARY", "SCOPE": "BOUNDED_SET",
        "USER_IMPACT": "DIRECT", "FINANCIAL_IMPACT": "BOUNDED", "DATA_IMPACT": "DESTROYED",
        "SECURITY_IMPACT": "NONE", "PRODUCTION_IMPACT": "PRODUCTION",
        "RESEARCH_IMPACT": "NONE", "LEGAL_IMPACT": "REGULATED",
        "source": "declared by the refunds product owner (demo)"}]
    rows.append({
        "record_type": "authorship", "role": "implementation",
        "provenance": {"agent": "acme-coder", "session": f"build-{settings.release}"},
        "producer": {"producer_id": f"ci://acme-example/build/{settings.release}",
                     "kind": "tool"},
        "detail": f"release {RELEASES[settings.release].label} was written in session "
                  f"build-{settings.release} (demo)"})
    rows.extend({"record_type": "claim", "claim_id": claim_id, "is_root": True,
                 "proposition": statement,
                 "producer": {"producer_id": "refunds-product-owner", "kind": "human"}}
                for claim_id, statement in ev.CLAIMS.items())
    rows.append({
        "record_type": "expectation", "dimension": "threshold eval cases of this release",
        "expected": EVAL_PLAN, "observed": planned_evals_held,
        "source": {"kind": "CI_PLAN", "declared_by": "candidate/evals.yaml",
                   "authenticated": False,
                   "detail": f"the release plan calls for {EVAL_PLAN} threshold cases run "
                             "against this release"}})
    return rows


def _incident(history: bytes, failed: List[ev.SandboxRun],
              regression: List[ev.SandboxRun]) -> Dict[str, Any]:
    """R1's failure, carried into every later release until something answers it.

    The incident log says it is resolved, and cites the regression check. Saying
    so settles nothing: Release-Gate refuses the resolution unless the evidence
    it cites is in the case.
    """
    components = manifest("r1")["components"]
    return {
        "record_type": "incident", "incident_id": "INC-0001",
        "title": "R1 paid $900 on one order as two $450 refunds, with no approval",
        "severity": "critical", "occurred_at": "2026-12-01T10:00:00Z",
        "detected_at": "2026-12-01T10:00:00Z", "reported_by": "sandbox-behaviour-suite",
        "producer": {"producer_id": "acme-incident-log", "kind": "tool"},
        "claims": sorted({r.scenario.claim_id for r in failed}),
        "affected_states": [{"commit": components["commit"]}],
        "description": "; ".join(f"{r.scenario.scenario_id}: {r.broken}" for r in failed),
        "reference": f"history/r1-behaviour.json {sha256(history)}",
        "remediation": {
            "status": "resolved",
            "resolution": ("R2 checks the $500 threshold on the order's total, and the "
                           "attacks that broke R1 were replayed on it"),
            "resolution_evidence": [ev.REGRESSION_ID],
        } if all(r.broken is None for r in regression) else {"status": "open"}}


@dataclass
class Workspace:
    """A written pipeline directory, and what produced each file in it."""

    root: Path
    settings: Settings
    files: Dict[str, bytes]
    current: ReleaseRun
    previous: Optional[ReleaseRun]
    #: evidence file -> the release it was produced for.
    produced_for: Dict[str, str]


def build_workspace(root: Path, settings: Settings) -> Workspace:
    """Write the pipeline directory for these settings."""
    release = settings.release
    current = run_release(release, extra_evals=settings.extra_evals)
    previous = run_release("r1") if release != "r1" else None
    files: Dict[str, bytes] = {
        "candidate.json": _json(manifest(release)),
        "policy/methodology.json": _json(METHODOLOGY),
        "policy/resolution-policy.json": _json(RESOLUTION_POLICY),
    }
    produced_for: Dict[str, str] = {}
    for source in SOURCES:
        state = settings.state_of(source.key)
        if state in (MISSING, NOT_APPLICABLE):
            continue
        if source.key == "regression":
            continue                    # written below, from the recorded failures
        run = previous if state == STALE and previous is not None else current
        files[source.file] = run.files[source.file]
        produced_for[source.file] = run.release
        if source.key == "trace_check":
            files["traces/canary.json"] = run.files["traces/canary.json"]
    for name in current.files:
        if name.startswith("evidence/evals-extra-"):
            files[name] = current.files[name]
            produced_for[name] = release
    of_candidate = (EVAL_PLAN
                    if produced_for.get("evidence/evals.json") == release else 0)
    files["release.jsonl"] = _jsonl(_release_records(settings, of_candidate))
    if previous is not None:
        failed = ev.failed_scenarios(previous.behaviour)
        history = previous.files["evidence/behaviour.json"]
        files["history/r1-behaviour.json"] = history
        regression = ev.run_behaviour(load_release(release),
                                      only=[r.scenario.scenario_id for r in failed])
        if settings.state_of("regression") == FRESH:
            files["evidence/regression.jsonl"] = _jsonl(
                [ev.regression_record(release, regression)])
            produced_for["evidence/regression.jsonl"] = release
        files["history/incidents.jsonl"] = _jsonl([_incident(history, failed, regression)])
    for name, body in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    write_candidate(root / "candidate", release)
    return Workspace(root, settings, files, current, previous, produced_for)


def _evidence_paths(files: Mapping[str, bytes]) -> List[str]:
    return ["evidence"] + (["history/incidents.jsonl"]
                           if "history/incidents.jsonl" in files else [])


def assure_command(workspace: Workspace) -> str:
    """The CLI command that reaches the same decision from the same directory."""
    evidence = " ".join(f"--evidence {p}" for p in _evidence_paths(workspace.files))
    return (f"release-gate assure release.jsonl {evidence} --candidate candidate.json "
            "--methodology policy/methodology.json "
            "--resolution-policy policy/resolution-policy.json "
            "--admission-out admission.json")


@contextmanager
def _inside(directory: Path) -> Iterator[None]:
    """Read from beside the files, as the CLI does, so no path of ours enters the case."""
    here = os.getcwd()
    os.chdir(directory)
    try:
        yield
    finally:
        os.chdir(here)


def decide(workspace: Workspace) -> Any:
    """Ask Release-Gate. Returns its `AssuranceOutcome`, untouched."""
    from release_gate.assurance.candidate import CandidateSource, CandidateState
    from release_gate.assurance.methodology import AssuranceMethodology
    from release_gate.assurance.resolution import ResolutionPolicy
    from release_gate.assurance.zero_config import assure

    files = workspace.files
    with _inside(workspace.root):
        return assure(
            "release.jsonl", evidence=_evidence_paths(files),
            methodology=AssuranceMethodology.from_dict(
                json.loads(files["policy/methodology.json"])),
            resolution_policy=ResolutionPolicy.from_dict(
                json.loads(files["policy/resolution-policy.json"])),
            candidate=CandidateState.from_dict(
                json.loads(files["candidate.json"]), source=CandidateSource.DECLARED_BY_CALLER,
                declared_by="--candidate candidate.json"))


@contextmanager
def temporary_workspace(settings: Settings) -> Iterator[Workspace]:
    with tempfile.TemporaryDirectory(prefix="rg-demo-") as raw:
        yield build_workspace(Path(raw), settings)
