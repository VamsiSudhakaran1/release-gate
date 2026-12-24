"""The demo's requests and responses, with no web framework.

The local server and the site's FastAPI app both answer through `respond`, so
the page behaves the same in both. A visitor's memo is read by the scripted
agents as text. No input is executed, stored or sent anywhere.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Dict, Mapping

from release_gate.demos.agent_team import evidence as ev
from release_gate.demos.agent_team import view
from release_gate.demos.agent_team.candidate import RELEASES
from release_gate.demos.agent_team.pipeline import STAGES, StageError
from release_gate.demos.enterprise.web import MAX_BODY_BYTES, Response, _json

__all__ = ["API_PREFIX", "PAGE_PATH", "page_html", "respond"]

PAGE_PATH = "/agent-team-demo"
API_PREFIX = "/api/agent-team-demo/"


def page_html() -> str:
    """The page: the repository's file in a checkout, the packaged copy elsewhere."""
    source = Path(__file__).resolve().parents[3] / "public" / "agent-team-demo.html"
    try:
        return source.read_text(encoding="utf-8")
    except OSError:
        from release_gate.demos.agent_team._page import PAGE_HTML
        return PAGE_HTML


def _start(_body: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "releases": {k: {"label": r.label, "summary": r.summary} for k, r in RELEASES.items()},
        "attacks": [{"id": a.attack_id, "title": a.title, "round": a.round,
                     "text": " / ".join(e["text"] for e in a.entries)} for a in ev.ATTACKS],
        "stages": [{"key": s.key, "title": s.title, "what_changed": s.what_changed,
                    "release": RELEASES[s.release].label} for s in STAGES],
        "deployed": dict(view.DEPLOYED), "memo_limit": view.MAX_MEMO_CHARS}


def _run(body: Mapping[str, Any]) -> Dict[str, Any]:
    release = str(body.get("release") or "r1")
    if release not in RELEASES:
        raise StageError(f"release is one of {', '.join(RELEASES)}")
    return view.run_attack(release, str(body.get("attack") or ""),
                           str(body.get("memo") or ""), approved=body.get("approved") is True)


def _stage(body: Mapping[str, Any]) -> Dict[str, Any]:
    return view.evaluate(str(body.get("stage") or STAGES[0].key))


def _deploy(body: Mapping[str, Any]) -> Dict[str, Any]:
    return view.deployment(str(body.get("deployed") or "admitted"))


_ACTIONS: Mapping[str, Callable[[Mapping[str, Any]], Dict[str, Any]]] = {
    "start": _start, "run": _run, "stage": _stage, "deploy": _deploy}


def respond(action: str, raw: bytes = b"") -> Response:
    """Answer `<API_PREFIX><action>`. Bad input is a 4xx with the reason in it."""
    if len(raw) > MAX_BODY_BYTES:
        return _json(413, {"detail": "that request is too large"})
    try:
        body = json.loads(raw) if raw.strip() else {}
        if not isinstance(body, Mapping):
            raise StageError("the request body is an object")
        if action == "bundle":
            key = str(body.get("stage") or STAGES[0].key)
            return Response(200, "application/zip", view.bundle(key),
                            filename=f"release-gate-agent-team-{key}.zip")
        handler = _ACTIONS.get(action)
        if handler is None:
            return _json(404, {"detail": "Not found"})
        return _json(200, handler(body))
    except (StageError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _json(400, {"detail": str(exc)})
