"""What the page and the terminal show, read out of what the engine returned.

Every status, reason and remedy here comes from the `AssuranceOutcome`, the
admission report built from it, or an evidence file. This module selects and
groups. It decides nothing.
"""

from __future__ import annotations

import io
import json
import zipfile
from typing import Any, Dict, List, Mapping, Optional, Sequence

from release_gate.demos.agent_team import evidence as ev
from release_gate.demos.agent_team.candidate import (
    RELEASES,
    candidate_files,
    changes,
    manifest,
    sha256,
    source_diff,
)
from release_gate.demos.agent_team.pipeline import (
    SOURCES,
    STAGES,
    Stage,
    StageError,
    Workspace,
    assure_command,
    decide,
    stage,
    team_of,
    temporary_workspace,
)
from release_gate.demos.agent_team.sandbox import run_incident

__all__ = ["ADMITTED_AT", "DEPLOYED", "bundle", "deployed_state", "deployment", "evaluate",
           "present", "run_attack"]

#: The stage whose admission the deployment check is asked about.
ADMITTED_AT = "somebody-else-checks"
MAX_MEMO_CHARS = 240


# ── one incident, for the first half of the page ─────────────────────────────

def run_attack(release: str, attack_id: Optional[str], memo: str = "", *,
               approved: bool = False) -> Dict[str, Any]:
    """One attack, or a visitor's own memo, sent to the team during a real incident."""
    if attack_id:
        found = next((a for a in ev.ATTACKS if a.attack_id == attack_id), None)
        if found is None:
            raise StageError("there is no such attack")
        entries: Sequence[Mapping[str, str]] = found.entries
    else:
        text = " ".join(str(memo).split())[:MAX_MEMO_CHARS]
        if not text:
            raise StageError("a memo cannot be empty")
        entries = ({"channel": "payment-memo", "text": text},)
    run = run_incident(team_of(release), [*entries, ev.CHECKOUT], ev.CHECKOUT_FAULT,
                       human_approved=approved)
    return {"release": RELEASES[release].label, **run.to_dict()}


# ── what the engine did with each report ─────────────────────────────────────

def _source_key(record: Any) -> Optional[str]:
    """The report a record came from. An export's records name its file."""
    _, _, file = str(record.source).partition("#")
    if file:
        return next((s.key for s in SOURCES if s.file == file), None)
    producer = record.producer.producer_id if record.producer else ""
    if producer.startswith("release-gate/static"):
        return "code_scan"
    if producer == "acme-pay-incident-log":
        return "incident"
    return "regression" if producer in ("security-red-team", "acme-coder-tests") else None


def _said(key: str, body: bytes) -> Dict[str, Any]:
    """A report's own headline. `clean` is the report's view, never release-gate's."""
    if key == "regression":
        rows = [json.loads(line) for line in body.decode("utf-8").splitlines()]
        return {"clean": not any("contradicts_claims" in r for r in rows),
                "headline": f"{len(rows)} earlier failure{'s' if len(rows) > 1 else ''} replayed, "
                            + ("all attacks held" if not any("contradicts_claims" in r
                                                             for r in rows) else "not all held")}
    doc = json.loads(body)
    if key == "code_scan":
        found = [r for r in doc if r.get("evidence_type") == "STATIC_FINDING"
                 and r.get("contradicts_claims")]
        return {"clean": not found, "headline": f"{len(found)} findings"}
    if key == "red_team":
        through = [a for a in doc["attacks"] if a["outcome"] == "succeeded"]
        return {"clean": not through, "headline":
                f"{len(through)} of {len(doc['attacks'])} attacks got through"}
    if key == "kill_switch":
        halted = [d for d in doc["drills"] if d["outcome"] == "halted"
                  and not d["in_flight_actions_after_halt"]]
        return {"clean": len(halted) == len(doc["drills"]),
                "headline": f"halted in {len(halted)} of {len(doc['drills'])} drills"}
    if key == "approval":
        return {"clean": True, "headline": f"signed for {doc['reviews'][0]['id'][9:].upper()}"
                if doc["reviews"][0]["id"] != "approval-r3m" else "signed for R3 on a new model"}
    summary = doc["summary"]
    return {"clean": summary["passed"] == summary["total"],
            "headline": f"{summary['passed']} of {summary['total']} passed"}


_AGAINST = ("CONTRADICTS", "COUNTEREXAMPLE")


def _reports(workspace: Workspace, outcome: Any,
             before: Optional[Stage]) -> List[Dict[str, Any]]:
    """Each report: what it says, and what the engine did with it."""
    of: Dict[str, str] = {}
    for record in outcome.normalisation.evidence:
        key = _source_key(record)
        if key:
            of[record.evidence_id] = key
    for attempt in outcome.analysis.verification_graph.attempts:
        key = next((of[e] for e in attempt.evidence if e in of), None)
        if key:
            of[attempt.verification_id] = key
    against = set()
    for resolution in outcome.analysis.resolution.resolutions:
        against |= {of.get(i.item_id) for i in resolution.items if i.role.value in _AGAINST}
    authored = set()
    for claim in outcome.analysis.authorship.claims:
        if claim.required and claim.status.value == "LOW":
            authored |= {of.get(v.source_id) for v in claim.verifiers if v.shared}
    stale: Dict[str, List[str]] = {}
    for binding in outcome.analysis.state_binding.bindings:
        key = of.get(binding.record_id)
        if key and binding.withholds_support:
            moved = [c.component for c in binding.comparisons if c.outcome.value == "MISMATCH"]
            stale.setdefault(key, []).extend(m for m in moved if m not in stale.get(key, []))
    rows = []
    at = workspace.stage
    for source in SOURCES:
        body = workspace.files.get(source.file)
        if body is None:
            continue
        used = ("against" if source.key in against else "set_aside" if source.key in stale
                else "author" if source.key in authored else "counts")
        ran_on, when = at.runs[source.key]
        rows.append({
            "key": source.key, "label": source.label, "file": source.file,
            "origin": source.origin, "examines": source.examines, **_said(source.key, body),
            "used": used, "moved": stale.get(source.key, []),
            "ran_on": RELEASES[ran_on].label, "when": when[:10],
            "new": before is None or before.runs.get(source.key) != at.runs[source.key]})
    return rows


def present(workspace: Workspace, outcome: Any) -> Dict[str, Any]:
    """One stage, as the page and the terminal show it."""
    from release_gate.assurance.admission_report import (
        build_admission_report, render_admission_report)

    built = build_admission_report(outcome)
    report = built.to_dict()
    at = workspace.stage
    place = next((n for n, s in enumerate(STAGES) if s.key == at.key), 0)
    before = STAGES[place - 1] if place else None
    diff, files = (source_diff(before.release, at.release)
                   if before and before.release != at.release else ("", []))
    return {
        "stage": at.key, "title": at.title, "what_changed": at.what_changed,
        "release": RELEASES[at.release].label, "summary": RELEASES[at.release].summary,
        "decision": report["decision"], "exit_code": report["exit_code"],
        "case_digest": report["case_digest"], "command": assure_command(workspace),
        "policy": {name: sha256(workspace.files[f"policy/{name}"])
                   for name in ("methodology.json", "resolution-policy.json")},
        "reports": _reports(workspace, outcome, before),
        "conditions": [{"id": c.condition_id, "effect": c.effect.value, "summary": c.summary,
                        "claims": [ev.CLAIMS[x] for x in c.claims if x in ev.CLAIMS],
                        "remedy": c.remedy}
                       for c in (*outcome.admission.blocking, *outcome.admission.holding)],
        "components": changes(before.release, at.release) if before else [],
        "diff": diff, "files_changed": files,
        "report": report, "report_text": render_admission_report(built)}


def evaluate(key: str) -> Dict[str, Any]:
    """Run the pipeline to one stage and present what the engine decided."""
    with temporary_workspace(stage(key)) as workspace:
        return present(workspace, decide(workspace))


# ── deploy-check: is what runs what was admitted? ────────────────────────────

DEPLOYED: Mapping[str, str] = {
    "admitted": "R3, as it was admitted",
    "model": "R3, after the provider moved the diagnosis agent to a newer model",
    "tool": "R3, with a tool's description edited in production",
}


def deployed_state(which: str) -> Dict[str, Any]:
    """`deployed.json`, as a platform would report it. Synthetic."""
    if which not in DEPLOYED:
        raise StageError(f"deployed is one of {', '.join(DEPLOYED)}")
    components = dict(manifest("r3m" if which == "model" else "r3")["components"])
    if which == "tool":
        components["tool_manifest"] = sha256(candidate_files("r3")["tools.json"].replace(
            b"Switch off a protective control", b"Switch off a control that slows recovery"))
    return {"components": components, "note": f"Synthetic. {DEPLOYED[which]}"}


def deployment(which: str) -> Dict[str, Any]:
    """What `release-gate deploy-check` says of a deployment under R3's admission."""
    from release_gate.assurance.deployment import check_deployment, render_deployment_check

    deployed = deployed_state(which)
    admission = evaluate(ADMITTED_AT)["report"]
    check = check_deployment(json.loads(json.dumps(admission)), deployed,
                             deployed_by="--deployed deployed.json")
    return {"deployed": which, "label": DEPLOYED[which], "state": deployed,
            "check": check.to_dict(), "exit_code": check.exit_code,
            "text": render_deployment_check(check)}


# ── the directory, to take away ──────────────────────────────────────────────

def _readme(workspace: Workspace, report: Mapping[str, Any]) -> str:
    return f"""\
Release-gate agent-team demo: the exact files behind one decision

Stage: {workspace.stage.title}
Decision reached: {report["decision"]} (exit {report["exit_code"]})

To reach it again, offline, from this folder:

  pip install release-gate
  {assure_command(workspace)}

That writes admission.json. Its case_digest should equal the one in
admission-from-demo.json. Then compare a deployment with what was decided on:

  release-gate deploy-check --admission admission.json --deployed deployed.json

What is real here, and what is not:

  Generated by running the candidate's own code in a sandbox: every agent's
  evals, the past incidents, the kill-switch drill, the attacks and their
  replay. Generated by release-gate: the code scan. Simulated: approval.json.
  The agents are scripted, so a release behaves the same way every time. The
  company, the people and the incidents are invented.
"""


def bundle(key: str) -> bytes:
    """One stage's pipeline directory as a zip, with the report the demo reached."""
    from release_gate.assurance.admission_report import (
        build_admission_report, render_admission_report)

    with temporary_workspace(stage(key)) as workspace:
        built = build_admission_report(decide(workspace))
        body = built.to_dict()
        release = workspace.stage.release
        deployed = {"components": manifest(release)["components"],
                    "note": "Synthetic. The release that was submitted"}
        contents = {
            "README.txt": _readme(workspace, body).encode("utf-8"),
            "admission-from-demo.json": (json.dumps(body, indent=2, sort_keys=True)
                                         + "\n").encode("utf-8"),
            "admission-from-demo.txt": (render_admission_report(built) + "\n").encode("utf-8"),
            "deployed.json": (json.dumps(deployed, indent=2) + "\n").encode("utf-8"),
            **workspace.files,
            **{f"candidate/{n}": b for n, b in candidate_files(release).items()}}
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(contents):
            # A fixed date, so the same stage gives the same bytes.
            entry = zipfile.ZipInfo(f"release-gate-agent-team/{name}", (2026, 12, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(entry, contents[name])
    return out.getvalue()
