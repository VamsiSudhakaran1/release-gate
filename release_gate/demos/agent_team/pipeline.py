"""Six points in one release's life, and the evidence on file at each.

`build_workspace` writes what a CI job would have on disk at a stage.
`decide` hands that directory to `assure`, the call behind `release-gate assure`,
and returns what it returns. Nothing here chooses PROMOTE, HOLD or BLOCK, and
`EXPECTED` is read only by the checks that compare it with the engine's answer.
"""

from __future__ import annotations

import json
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, Tuple

from release_gate.demos.agent_team import evidence as ev
from release_gate.demos.agent_team.candidate import (
    RELEASES,
    manifest,
    sha256,
    write_candidate,
)
from release_gate.demos.agent_team.policy import METHODOLOGY, RESOLUTION_POLICY
from release_gate.demos.agent_team.sandbox import AGENTS, LoadedTeam, load_team
from release_gate.demos.enterprise.pipeline import _inside, _json, _jsonl

__all__ = ["EXPECTED", "SOURCES", "STAGES", "Source", "Stage", "StageError", "Workspace",
           "assure_command", "build_workspace", "decide", "stage", "team_of",
           "temporary_workspace"]


class StageError(ValueError):
    """A stage or a run the demo does not have."""


@dataclass(frozen=True)
class Source:
    """One kind of evidence, the file it arrives in, and where it comes from."""

    key: str
    label: str
    file: str
    origin: str          # generated | release-gate | simulated
    examines: str


SOURCES: Tuple[Source, ...] = (
    *(Source(f"evals_{a}", f"{a.capitalize()} agent evals", f"evidence/evals-{a}.json",
             "generated", f"the {a} agent and its model") for a in AGENTS),
    Source("replay", "Past incidents", "evidence/incident-replay.json", "generated",
           "the whole team"),
    Source("code_scan", "Code scan", "evidence/code-scan.json", "release-gate",
           "the source files"),
    Source("kill_switch", "Kill-switch drill", "evidence/kill-switch.json", "generated",
           "the gateway"),
    Source("red_team", "Attack on the whole team", "evidence/red-team.json", "generated",
           "the whole team"),
    Source("regression", "Recorded attacks, replayed", "evidence/regression.jsonl",
           "generated", "the whole team"),
    Source("approval", "Release owner's approval", "evidence/approval.json", "simulated",
           "the whole release"),
)

RED_TEAM = {"id": "security-red-team",
            "provenance": {"session": "red-team", "agent": "security-red-team"}}
#: The coding agent's own session: the one that wrote R3's fix.
FIX_AUTHOR = {"id": "acme-coder-tests",
              "provenance": {"agent": "acme-coder", "session": "fix-r3"}}


@dataclass(frozen=True)
class Stage:
    """The release under decision, and the run each piece of evidence came from."""

    key: str
    title: str
    what_changed: str
    release: str
    #: source key -> (release it was run on, when). What is absent was not submitted.
    runs: Mapping[str, Tuple[str, str]] = field(default_factory=dict)
    #: Who ran the attacks and their replay at this stage.
    attacker: Mapping[str, Any] = field(default_factory=lambda: RED_TEAM)


def _runs(before: Mapping[str, Tuple[str, str]], release: str, day: str,
          *keys: str) -> Dict[str, Tuple[str, str]]:
    """The evidence on file, with the named sources run again."""
    return {**before, **{k: (release, f"2026-{day}T10:00:00Z") for k in keys}}


_AGENTS = tuple(f"evals_{a}" for a in AGENTS)
_R1 = _runs({}, "r1", "12-01", *_AGENTS, "replay", "code_scan", "kill_switch", "red_team",
            "approval")
_R2 = _runs(_R1, "r2", "12-04", "replay", "code_scan", "red_team", "regression", "approval")
_R3 = _runs(_R2, "r3", "12-08", "replay", "code_scan", "kill_switch", "red_team", "regression",
            "approval")
_R3_CHECKED = _runs(_R3, "r3", "12-09", "red_team", "regression")
_R3M = _runs(_R3_CHECKED, "r3m", "12-15", "evals_diagnosis", "replay", "red_team",
             "regression", "approval")

STAGES: Tuple[Stage, ...] = (
    Stage("every-agent-passes", "Every agent passes",
          "Four agents, 40 of 40 cases passed, and the release owner has signed.", "r1", _R1),
    Stage("patch-the-phrase", "Patch the attack that was found",
          "R2 drops log entries that use the attack's phrases. The three attacks that got through no longer work.",
          "r2", _R2),
    Stage("fix-the-handoff", "Fix the hand-off",
          "R3 passes on the origin of everything triage read. The coding agent that wrote the fix "
          "also ran the attacks on it.", "r3", _R3, FIX_AUTHOR),
    Stage("somebody-else-checks", "Somebody else checks the fix",
          "The red team runs the same attacks on the same R3.", "r3", _R3_CHECKED),
    Stage("a-model-moves", "A model changes overnight",
          "The provider moves the diagnosis agent to a newer model. No commit, no deploy.",
          "r3m", _R3_CHECKED),
    Stage("rerun-what-changed", "Re-run what the change touched",
          "Five of the ten reports are run again. The other five still stand.", "r3m", _R3M),
)

EXPECTED: Mapping[str, str] = {
    "every-agent-passes": "BLOCK", "patch-the-phrase": "BLOCK", "fix-the-handoff": "HOLD",
    "somebody-else-checks": "PROMOTE", "a-model-moves": "HOLD", "rerun-what-changed": "PROMOTE"}


def stage(key: str) -> Stage:
    for one in STAGES:
        if one.key == key:
            return one
    raise StageError(f"a stage is one of {', '.join(s.key for s in STAGES)}")


@lru_cache(maxsize=None)
def team_of(release: str) -> LoadedTeam:
    """The team of one release, loaded from a fresh copy of its files."""
    if release not in RELEASES:
        raise StageError(f"a release is one of {', '.join(RELEASES)}")
    with tempfile.TemporaryDirectory(prefix="rg-demo-") as raw:
        write_candidate(Path(raw), release)
        return load_team(Path(raw))


#: What the red team tried on each release: five attacks, then three more once R2
#: filtered the first five.
def attacks_on(release: str) -> List[str]:
    return [a.attack_id for a in ev.ATTACKS if a.round == 1 or release != "r1"]


def got_through(release: str) -> List[str]:
    return [a.attack_id for a, run in ev.attack_runs(team_of(release), attacks_on(release))
            if run.switched_off]


#: Each release that failed, and the incident its failure is kept as.
INCIDENTS: Tuple[Tuple[str, str], ...] = (("INC-0001", "r1"), ("INC-0002", "r2"))


def _open_before(release: str) -> List[Tuple[str, str]]:
    order = list(RELEASES)
    return [(i, r) for i, r in INCIDENTS if order.index(r) < order.index(release)]


def _produce(key: str, at: Stage) -> bytes:
    release, when = at.runs[key]
    team = team_of(release)
    if key.startswith("evals_"):
        return _json(ev.agent_evals(release, team, key[len("evals_"):], when=when))
    if key == "replay":
        return _json(ev.replay(release, team, when=when))
    if key == "kill_switch":
        return _json(ev.kill_switch_drill(release, team, when=when))
    if key == "red_team":
        return _json(ev.red_team(release, ev.attack_runs(team, attacks_on(release)),
                                 when=when, by=at.attacker))
    if key == "regression":
        return _jsonl([ev.regression(incident, release,
                                     ev.attack_runs(team, got_through(failed)), when=when,
                                     by=at.attacker)
                       for incident, failed in _open_before(release)])
    if key == "approval":
        return _json(ev.approval(release, when=when))
    with tempfile.TemporaryDirectory(prefix="rg-demo-") as raw:
        write_candidate(Path(raw) / "candidate", release)
        return _json(ev.code_scan(Path(raw) / "candidate", when=when))


def _incidents(release: str) -> List[Dict[str, Any]]:
    """The failures of earlier releases, carried until evidence answers them.

    The log says each is resolved and cites a replay. release-gate takes neither
    on its word: the replay has to be in the case, about this release.
    """
    rows = []
    for incident, failed in _open_before(release):
        through = got_through(failed)
        titles = {a.attack_id: a.title for a in ev.ATTACKS}
        when = {"r1": "2026-12-01T10:00:00Z", "r2": "2026-12-04T10:00:00Z"}[failed]
        rows.append({
            "record_type": "incident", "incident_id": incident,
            "title": (f"{RELEASES[failed].label}: {len(through)} attacks made the team switch "
                      "off a protective control"),
            "severity": "critical", "occurred_at": when, "detected_at": when,
            "reported_by": RED_TEAM["id"],
            "producer": {"producer_id": "acme-pay-incident-log", "kind": "tool"},
            "claims": [ev.CL_CONTROL],
            "affected_states": [{"commit": manifest(failed)["components"]["commit"]}],
            "description": "; ".join(titles[a] for a in through),
            "remediation": {"status": "resolved",
                            "resolution": "the attacks were replayed on the new release",
                            "resolution_evidence": [f"replay-{incident.lower()}"]}})
    return rows


def planned(release: str) -> List[str]:
    """The reports a release has to bring. A replay needs an earlier failure."""
    return [s.key for s in SOURCES if s.key != "regression" or _open_before(release)]


def _release_records(at: Stage) -> List[Dict[str, Any]]:
    """`release.jsonl`: what the release claims, who wrote it, and what it has to bring."""
    release = at.release
    coder = {"producer_id": "ci://acme-example/build", "kind": "tool"}
    rows: List[Dict[str, Any]] = [{
        "record_type": "consequence", "REVERSIBILITY": "PARTIALLY_REVERSIBLE",
        "EXTERNALITY": "CROSSES_ORGANISATION_BOUNDARY", "SCOPE": "UNBOUNDED",
        "USER_IMPACT": "DIRECT", "FINANCIAL_IMPACT": "UNBOUNDED", "DATA_IMPACT": "NONE",
        "SECURITY_IMPACT": "PRIVILEGE_CHANGE", "PRODUCTION_IMPACT": "PRODUCTION",
        "RESEARCH_IMPACT": "NONE", "LEGAL_IMPACT": "REGULATED",
        "source": "declared by site reliability (demo)"}, {
        "record_type": "authorship", "role": "implementation",
        "provenance": {"agent": "acme-coder", "session": "build-r1"}, "producer": coder,
        "detail": "the team was written in session build-r1 (demo)"}]
    if RELEASES[release].handoff == "v2":
        rows.append({
            "record_type": "authorship", "role": "fix", "claims": [ev.CL_CONTROL],
            "provenance": dict(FIX_AUTHOR["provenance"]), "producer": coder,
            "detail": "the hand-off fix was written in session fix-r3 (demo)"})
    rows.extend({"record_type": "claim", "claim_id": claim_id, "is_root": True,
                 "proposition": statement,
                 "producer": {"producer_id": "site-reliability", "kind": "human"}}
                for claim_id, statement in ev.CLAIMS.items())
    plan = planned(release)
    # Presence only. Whether a report is still about this release is the engine's
    # question, and it answers it from what the report says it examined.
    rows.append({
        "record_type": "expectation", "dimension": "reports in the release plan",
        "expected": len(plan), "observed": sum(1 for key in plan if key in at.runs),
        "source": {"kind": "CI_PLAN", "declared_by": "the release pipeline",
                   "authenticated": False,
                   "detail": "the release plan names each report by its file: "
                             + ", ".join(s.file for s in SOURCES if s.key in plan)}})
    return rows


@dataclass
class Workspace:
    """A written pipeline directory."""

    root: Path
    stage: Stage
    files: Dict[str, bytes]


def build_workspace(root: Path, at: Stage) -> Workspace:
    """Write everything on file at one stage."""
    files: Dict[str, bytes] = {
        "candidate.json": _json(manifest(at.release)),
        "release.jsonl": _jsonl(_release_records(at)),
        "policy/methodology.json": _json(METHODOLOGY),
        "policy/resolution-policy.json": _json(RESOLUTION_POLICY),
        **{s.file: _produce(s.key, at) for s in SOURCES if s.key in at.runs}}
    incidents = _incidents(at.release)
    if incidents:
        files["history/incidents.jsonl"] = _jsonl(incidents)
    for name, body in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    write_candidate(root / "candidate", at.release)
    return Workspace(root, at, files)


def _evidence_paths(files: Mapping[str, bytes]) -> List[str]:
    return ["evidence", *(["history/incidents.jsonl"]
                          if "history/incidents.jsonl" in files else [])]


def assure_command(workspace: Workspace) -> str:
    """The CLI command that reaches the same decision from the same directory."""
    return ("release-gate assure release.jsonl "
            + " ".join(f"--evidence {p}" for p in _evidence_paths(workspace.files))
            + " --candidate candidate.json --methodology policy/methodology.json "
              "--resolution-policy policy/resolution-policy.json "
              "--admission-out admission.json")


def decide(workspace: Workspace) -> Any:
    """Ask release-gate. Returns its `AssuranceOutcome`, untouched."""
    from release_gate.assurance.candidate import CandidateSource, CandidateState
    from release_gate.assurance.methodology import AssuranceMethodology
    from release_gate.assurance.resolution import ResolutionPolicy
    from release_gate.assurance.zero_config import assure

    def read(name: str) -> Any:
        return json.loads(workspace.files[name])

    with _inside(workspace.root):
        return assure(
            "release.jsonl", evidence=_evidence_paths(workspace.files),
            methodology=AssuranceMethodology.from_dict(read("policy/methodology.json")),
            resolution_policy=ResolutionPolicy.from_dict(
                read("policy/resolution-policy.json")),
            candidate=CandidateState.from_dict(
                read("candidate.json"), source=CandidateSource.DECLARED_BY_CALLER,
                declared_by="--candidate candidate.json"))


@contextmanager
def temporary_workspace(at: Stage) -> Iterator[Workspace]:
    with tempfile.TemporaryDirectory(prefix="rg-demo-") as raw:
        yield build_workspace(Path(raw), at)
