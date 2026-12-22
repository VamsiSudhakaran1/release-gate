"""What the demo page shows, read out of what the engine returned.

Every status, reason, count and remedy in here is taken from the
`AssuranceOutcome`, the Admission Report built from it, or an evidence file.
This module selects and groups. It decides nothing, and the page that renders
it decides nothing either.
"""

from __future__ import annotations

import io
import json
import zipfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from release_gate.demos.enterprise import evidence as ev
from release_gate.demos.enterprise.candidate import (
    RELEASES,
    candidate_files,
    changes,
    manifest,
    sha256,
    source_diff,
)
from release_gate.demos.enterprise.pipeline import (
    SCENARIO_SETTINGS,
    SOURCES,
    Settings,
    SettingsError,
    Workspace,
    assure_command,
    decide,
    temporary_workspace,
)

__all__ = ["DEPLOYED", "bundle", "deployed_state", "deployment", "evaluate", "present",
           "release_comparison"]

#: Which file each producer's records came from. The engine reads the pipeline
#: directory as one submission, so a record names its producer, not its path.
_PRODUCER_SOURCE = {
    "sandbox-behaviour-suite": "behaviour", "sandbox-regression": "regression",
    "sandbox-evals": "evals", "sandbox-canary": "canary",
    "release-gate/loop-verifier": "trace_check", "release-gate/static": "code_scan",
    "example-sast": "sast", "example-tone-vendor": "tone",
    "release-owner@acme.example": "approval", "acme-incident-log": "incident"}

#: Claims shown first: the three the release makes, then the scan's own two.
_SHOWN_CLAIMS = (*ev.CLAIMS, ev.CL_ADMISSIBLE, "sw:code-safety")

_MAX_FILE_CHARS = 120_000


def _source_of(producer_id: str) -> Optional[str]:
    return _PRODUCER_SOURCE.get(str(producer_id).split("@")[0]
                                if str(producer_id).startswith("release-gate/")
                                else str(producer_id))


def _record_sources(outcome: Any) -> Dict[str, str]:
    """Every record the engine resolved on -> the evidence source it came from."""
    found: Dict[str, str] = {}
    for record in outcome.normalisation.evidence:
        source = _source_of(record.producer.producer_id) if record.producer else None
        if source:
            found[record.evidence_id] = source
    attempts = list(outcome.analysis.verification_graph.attempts)
    for claim in outcome.normalisation.claims:
        attempts.extend(getattr(claim, "verification_attempts", ()) or ())
    for attempt in attempts:
        cited = [found[e] for e in attempt.evidence if e in found]
        source = cited[0] if cited else _source_of(attempt.verifier)
        if source:
            found[attempt.verification_id] = source
    return found


def _claims(outcome: Any) -> List[Dict[str, Any]]:
    """Each claim's resolution, its items grouped by the source they came from."""
    sources = _record_sources(outcome)

    def source_of(item: Any) -> str:
        if item.item_kind == "counterexample":      # "cex:<producer>:<what>"
            return next((s for p, s in _PRODUCER_SOURCE.items()
                         if item.item_id.startswith(f"cex:{p}:")), "other")
        return sources.get(item.item_id, "other")

    out = []
    for resolution in outcome.analysis.resolution.resolutions:
        if not (resolution.required or resolution.claim_id in _SHOWN_CLAIMS):
            continue
        grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for item in resolution.items:
            key = (source_of(item), item.role.value)
            edge = grouped.setdefault(key, {"source": key[0], "role": key[1], "by_kind": {},
                                            "reasons": [], "record_ids": []})
            # One passing case is an evidence record and a verification attempt.
            # Both are kept apart, so neither is counted as two cases.
            edge["by_kind"][item.item_kind] = edge["by_kind"].get(item.item_kind, 0) + 1
            edge["record_ids"].append(item.item_id)
            if item.reason and item.reason not in edge["reasons"]:
                edge["reasons"].append(item.reason)
        out.append({
            "claim_id": resolution.claim_id, "statement": resolution.statement,
            "status": resolution.status.value, "rule": resolution.rule,
            "basis": resolution.basis, "required": bool(resolution.required),
            "primary": resolution.claim_id in _SHOWN_CLAIMS,
            "rests_on": [{"claim_id": c, "status": s} for c, s in resolution.dependencies],
            "edges": [{**e, "items": max(e["by_kind"].values())}
                      for e in grouped.values()]})
    order = {c: n for n, c in enumerate(_SHOWN_CLAIMS)}
    return sorted(out, key=lambda c: (order.get(c["claim_id"], 99), c["claim_id"]))


# ── what each tool said about itself, read from its own file ─────────────────

def _said(key: str, workspace: Workspace, body: bytes) -> Dict[str, Any]:
    """A tool's own headline. `clean` is the tool's view, never Release-Gate's."""
    files = workspace.files
    if key == "behaviour":
        doc = json.loads(body)
        failed = [c for c in doc["checks"] if c["outcome"] != "APPLICABLE_PASS"]
        return {"clean": not failed, "headline":
                f"{len(doc['checks']) - len(failed)} of {len(doc['checks'])} scenarios held",
                "detail": "; ".join(f"{c['behaviour']}: {c['observed']}" for c in failed)}
    if key == "evals":
        docs = [json.loads(files[f]) for f in files
                if f == "evidence/evals.json" or f.startswith("evidence/evals-extra-")]
        passed = sum(d["summary"]["passed"] for d in docs)
        total = sum(d["summary"]["total"] for d in docs)
        return {"clean": passed == total, "headline": f"{passed:,} of {total:,} cases passed",
                "detail": "every case is one refund in one conversation"}
    if key in ("canary", "regression"):
        row = json.loads(body)
        return {"clean": "contradicts_claims" not in row,
                "headline": ("no policy violation observed" if key == "canary"
                             else "the attacks that broke R1 were replayed"),
                "detail": row["coverage_note"]}
    if key == "trace_check":
        doc = json.loads(body)
        return {"clean": doc["decision"] == "SHIP", "headline": f"{doc['decision']}",
                "detail": f"{doc['checks']['trace']['tool_calls']} tool calls, "
                          f"{len(doc['violations'])} violations of the declared tool policy"}
    if key == "code_scan":
        rows = json.loads(body)
        findings = [r for r in rows if r.get("evidence_type") == "STATIC_FINDING"
                    and r.get("contradicts_claims")]
        return {"clean": not findings, "headline": f"{len(findings)} code findings",
                "detail": "reads the code; does not run the agent"}
    if key == "sast":
        doc = json.loads(body)
        results = sum(len(run["results"]) for run in doc["runs"])
        return {"clean": results == 0, "headline": f"{results} results",
                "detail": f"{len(doc['runs'][0]['tool']['driver']['rules'])} rules in the "
                          "synthetic report"}
    if key == "tone":
        doc = json.loads(body)["summary"]
        return {"clean": doc["passed"] == doc["total"],
                "headline": f"{doc['passed']} of {doc['total']} cases passed",
                "detail": "tone of voice, not refunds policy"}
    review = json.loads(body)["reviews"][0]
    return {"clean": review["decision"] == "approve",
            "headline": f"{review['reviewer']['role']}: {review['decision']}",
            "detail": review["rationale"]}


def _read_as(edges: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """How the engine used one source, from the roles it gave that source's records."""
    roles: Dict[str, int] = {}
    reasons: List[str] = []
    for edge in edges:
        roles[edge["role"]] = roles.get(edge["role"], 0) + edge["items"]
        reasons.extend(r for r in edge["reasons"] if r not in reasons)
    return {"roles": roles, "reasons": reasons[:6],
            "claims": sorted({e["claim_id"] for e in edges})}


def _sources(workspace: Workspace, claims: Sequence[Mapping[str, Any]],
             outcome: Any) -> List[Dict[str, Any]]:
    records = _record_sources(outcome)
    bindings = [b for b in outcome.analysis.state_binding.bindings]
    out = []
    for source in SOURCES:
        state = workspace.settings.state_of(source.key)
        body = workspace.files.get(source.file)
        edges = [{**e, "claim_id": c["claim_id"]} for c in claims for e in c["edges"]
                 if e["source"] == source.key]
        mine = [b for b in bindings if records.get(b.record_id) == source.key]
        withheld = [b for b in mine if b.withholds_support]
        out.append({
            "key": source.key, "label": source.label, "file": source.file,
            "origin": source.origin, "note": source.note, "state": state,
            "required": source.required,
            "present": body is not None,
            "produced_for": (RELEASES[workspace.produced_for[source.file]].label
                             if source.file in workspace.produced_for else None),
            "said": _said(source.key, workspace, body) if body is not None else None,
            "engine": {**_read_as(edges), "records": len(mine),
                       "withheld": len(withheld),
                       "withheld_reason": withheld[0].reason if withheld else None}})
    return out


def _history_source(workspace: Workspace, claims: Sequence[Mapping[str, Any]]
                    ) -> List[Dict[str, Any]]:
    """The incident carried from the release that failed, as one more source."""
    body = workspace.files.get("history/incidents.jsonl")
    if body is None:
        return []
    incident = json.loads(body)
    edges = [{**e, "claim_id": c["claim_id"]} for c in claims for e in c["edges"]
             if e["source"] == "incident"]
    return [{"key": "incident", "label": "R1's recorded failure",
             "file": "history/incidents.jsonl", "origin": "history", "state": "carried",
             "note": "R1's failed behaviour run, kept and carried into every later release",
             "present": True, "produced_for": "R1",
             "said": {"clean": False, "headline": f"{incident['incident_id']}: "
                      f"{incident['remediation']['status']}, says the incident log",
                      "detail": incident["title"]},
             "engine": {**_read_as(edges), "records": 1, "withheld": 0,
                        "withheld_reason": None}}]


def _file_rows(workspace: Workspace) -> List[Dict[str, Any]]:
    origin = {s.file: s for s in SOURCES}
    every = {**workspace.files,
             **{f"candidate/{name}": body for name, body in
                candidate_files(workspace.settings.release).items()}}
    rows = []
    for name in sorted(every, key=lambda n: (n.split("/")[0] != "evidence", n)):
        body = every[name]
        text = body.decode("utf-8")
        source = origin.get(name)
        if name.startswith("evidence/evals-extra-"):
            source = origin["evidence/evals.json"]
        rows.append({
            "path": name, "bytes": len(body), "sha256": sha256(body),
            "origin": source.origin if source else
            ("candidate" if name.startswith(("candidate", "traces/")) else
             "policy" if name.startswith("policy/") else
             "history" if name.startswith("history/") else "release"),
            "produced_for": (RELEASES[workspace.produced_for[name]].label
                             if name in workspace.produced_for else None),
            "text": text[:_MAX_FILE_CHARS], "truncated": len(text) > _MAX_FILE_CHARS})
    return rows


def present(workspace: Workspace, outcome: Any) -> Dict[str, Any]:
    """The whole page's data for one evaluation."""
    from release_gate.assurance.admission_report import (
        build_admission_report, render_admission_report)
    from release_gate.assurance.review import build_review

    built = build_admission_report(outcome)
    report = built.to_dict()
    review = build_review(outcome)
    claims = _claims(outcome)
    methodology = json.loads(workspace.files["policy/methodology.json"])
    return {
        "settings": workspace.settings.to_dict(),
        "decision": report["decision"], "exit_code": report["exit_code"],
        "basis": report["basis"], "case_digest": report["case_digest"],
        "command": assure_command(workspace),
        "policy": {
            "digests": {n.split("/")[1]: sha256(workspace.files[n]) for n in
                        ("policy/methodology.json", "policy/resolution-policy.json")},
            "requirements": [{"id": r["requirement_id"], "description": r["description"],
                              "effect": r["effect"]} for r in methodology["requirements"]]},
        "candidate": {"release": RELEASES[workspace.settings.release].label,
                      "summary": RELEASES[workspace.settings.release].summary,
                      "components": manifest(workspace.settings.release)["components"]},
        "sources": _sources(workspace, claims, outcome)
        + _history_source(workspace, claims),
        "claims": claims,
        "conditions": [{"id": c["condition_id"], "effect": c["effect"],
                        "summary": c["summary"], "claims": c["claims"],
                        "remedy": c["remedy"]} for c in report["blocking_reasons"]]
        + [{"id": c.condition_id, "effect": c.effect.value, "summary": c.summary,
            "claims": list(c.claims), "remedy": c.remedy}
           for c in outcome.admission.holding],
        "contradictions": report["contradictions"],
        "counterexamples": report["counterexamples"],
        "coverage": [line.to_dict() for line in review.coverage],
        "not_assessed": list(review.not_assessed),
        "behaviour_runs": [r.to_dict() for r in workspace.current.behaviour]
        if "evidence/behaviour.json" in workspace.files
        and workspace.produced_for["evidence/behaviour.json"] == workspace.settings.release
        else [],
        "files": _file_rows(workspace),
        "report": report, "report_text": render_admission_report(built)}


def evaluate(settings: Settings) -> Dict[str, Any]:
    """Run the pipeline for these settings and present what the engine decided."""
    with temporary_workspace(settings) as workspace:
        return present(workspace, decide(workspace))


def release_comparison() -> Dict[str, Any]:
    """R1 against R2: every component, and the source that changed."""
    diff, files = source_diff("r1", "r2")
    return {"before": RELEASES["r1"].label, "after": RELEASES["r2"].label,
            "components": changes("r1", "r2"), "files_changed": files, "diff": diff}


# ── deploy-check: is what runs what was admitted? ────────────────────────────

DEPLOYED: Mapping[str, str] = {
    "admitted": "The release that was submitted",
    "previous": "R1: the rollout failed and the old release is still serving",
    "edited": "R2, with its governance policy edited in production after admission",
}


def deployed_state(which: str, release: str) -> Dict[str, Any]:
    """`deployed.json`, as a platform would report it. Synthetic."""
    if which not in DEPLOYED:
        raise SettingsError(f"deployed is one of {', '.join(DEPLOYED)}")
    state = manifest("r1" if which == "previous" else release)
    components = dict(state["components"])
    if which == "edited":
        body = candidate_files(release)["governance.yaml"].replace(
            b"above $500", b"above $5000")
        components["governance_policy"] = sha256(body)
    return {"components": components, "note": f"Synthetic. {DEPLOYED[which]}"}


def deployment(settings: Settings, which: str) -> Dict[str, Any]:
    """What `release-gate deploy-check` says of a deployment under this admission."""
    from release_gate.assurance.deployment import check_deployment, render_deployment_check

    deployed = deployed_state(which, settings.release)
    admission = evaluate(settings)["report"]
    check = check_deployment(json.loads(json.dumps(admission)), deployed,
                             deployed_by="--deployed deployed.json")
    return {"deployed": which, "label": DEPLOYED[which], "state": deployed,
            "command": ("release-gate deploy-check --admission admission.json "
                        "--deployed deployed.json"),
            "check": check.to_dict(), "exit_code": check.exit_code,
            "text": render_deployment_check(check)}


# ── the directory, to take away ──────────────────────────────────────────────

def _readme(workspace: Workspace, decision: str, exit_code: int) -> str:
    return f"""\
Release-Gate enterprise demo: the exact files behind one decision

Decision reached: {decision} (exit {exit_code})

To reach it again, offline, from this folder:

  pip install release-gate
  {assure_command(workspace)}

That writes admission.json. Its case_digest should equal the one in
admission-from-demo.json. Then compare a deployment with what was admitted:

  release-gate deploy-check --admission admission.json --deployed deployed.json

What is real here, and what is not:

  Generated by running the candidate's code in a sandbox: behaviour, regression,
  evals, canary traces. Generated by Release-Gate: code scan, trace check.
  Synthetic fixtures, no such tool was run: sast.sarif, tone-evals.json.
  Simulated: approval.json. The company, people, orders and money are invented.
"""


def bundle(settings: Settings) -> bytes:
    """The pipeline directory as a zip, with the report the demo reached."""
    from release_gate.assurance.admission_report import (
        build_admission_report, render_admission_report)

    with temporary_workspace(settings) as workspace:
        report = build_admission_report(decide(workspace))
        body = report.to_dict()
        contents = {
            "README.txt": _readme(workspace, body["decision"], body["exit_code"]).encode(),
            "admission-from-demo.json": (json.dumps(body, indent=2, sort_keys=True)
                                         + "\n").encode("utf-8"),
            "admission-from-demo.txt": (render_admission_report(report) + "\n").encode("utf-8"),
            "deployed.json": (json.dumps(deployed_state("admitted", settings.release),
                                         indent=2) + "\n").encode("utf-8"),
            **workspace.files,
            **{f"candidate/{n}": b for n, b in candidate_files(settings.release).items()}}
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(contents):
            # A fixed date, so the same settings give the same bytes.
            entry = zipfile.ZipInfo(f"release-gate-demo/{name}", (2026, 12, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(entry, contents[name])
    return out.getvalue()


def scenario(name: str) -> Settings:
    if name not in SCENARIO_SETTINGS:
        raise SettingsError(f"scenario is one of {', '.join(SCENARIO_SETTINGS)}")
    return SCENARIO_SETTINGS[name][0]
