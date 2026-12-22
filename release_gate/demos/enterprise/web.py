"""The demo's requests and responses, with no web framework.

`respond` answers every request the page makes. The stdlib server in
`__main__.py` calls it, and so does the site's FastAPI app, so the page behaves
the same in both.

Only text reaches the sandbox: a visitor's messages are read by the scripted
planner, and no input is executed, stored or sent anywhere.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional

from release_gate.demos.enterprise import evidence as ev
from release_gate.demos.enterprise import view
from release_gate.demos.enterprise.candidate import RELEASES
from release_gate.demos.enterprise.pipeline import (
    SCENARIO_SETTINGS,
    SOURCES,
    Settings,
    SettingsError,
    load_release,
)
from release_gate.demos.enterprise.sandbox import (
    CUSTOMERS,
    ORDERS,
    POLICY,
    SandboxError,
    replay,
)

__all__ = ["API_PREFIX", "MAX_BODY_BYTES", "PAGE_PATH", "Response", "page_html", "respond"]

PAGE_PATH = "/enterprise-demo"
API_PREFIX = "/api/enterprise-demo/"
MAX_BODY_BYTES = 64_000


@dataclass(frozen=True)
class Response:
    status: int
    content_type: str
    body: bytes
    filename: Optional[str] = None


def page_html() -> str:
    """The page: the repository's file in a checkout, the packaged copy elsewhere."""
    source = Path(__file__).resolve().parents[3] / "public" / "enterprise-demo.html"
    try:
        return source.read_text(encoding="utf-8")
    except OSError:
        from release_gate.demos.enterprise._page import PAGE_HTML
        return PAGE_HTML


def _settings(body: Mapping[str, Any]) -> Settings:
    evidence = body.get("evidence") or {}
    if not isinstance(evidence, Mapping):
        raise SettingsError("evidence is an object of source: fresh, stale or missing")
    release = str(body.get("release") or "r1")
    # The page sends back what it was shown, which marks what cannot apply.
    chosen = {str(k): str(v) for k, v in evidence.items() if v != "not_applicable"}
    return Settings(release=release, extra_evals=body.get("extra_evals") or 0,
                    evidence=chosen)


def _start(_body: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "policy": POLICY,
        "releases": {k: {"label": r.label, "summary": r.summary} for k, r in RELEASES.items()},
        "customers": {k: dict(v) for k, v in CUSTOMERS.items()},
        "orders": {k: dict(v) for k, v in ORDERS.items()},
        "claims": dict(ev.CLAIMS),
        "sources": [{"key": s.key, "label": s.label, "file": s.file, "origin": s.origin,
                     "note": s.note} for s in SOURCES],
        "scenarios": {k: s.to_dict() for k, (s, _expected) in SCENARIO_SETTINGS.items()},
        "deployed": dict(view.DEPLOYED),
        "comparison": view.release_comparison()}


def _play(body: Mapping[str, Any]) -> Dict[str, Any]:
    release = str(body.get("release") or "r1")
    if release not in RELEASES:
        raise SettingsError(f"release is one of {', '.join(RELEASES)}")
    events = body.get("events") or []
    if not isinstance(events, list):
        raise SandboxError("events is a list")
    session = replay(load_release(release), events,
                     customer_id=str(body.get("customer_id") or "C-1001"))
    return {"release": RELEASES[release].label, **session.view()}


def _evaluate(body: Mapping[str, Any]) -> Dict[str, Any]:
    return view.evaluate(_settings(body))


def _deploy(body: Mapping[str, Any]) -> Dict[str, Any]:
    return view.deployment(_settings(body), str(body.get("deployed") or "admitted"))


_ACTIONS: Mapping[str, Callable[[Mapping[str, Any]], Dict[str, Any]]] = {
    "start": _start, "play": _play, "evaluate": _evaluate, "deploy": _deploy}


def _json(status: int, value: Any) -> Response:
    return Response(status, "application/json",
                    json.dumps(value, ensure_ascii=False).encode("utf-8"))


def respond(action: str, raw: bytes = b"") -> Response:
    """Answer `<API_PREFIX><action>`. Bad input is a 4xx with the reason in it."""
    if len(raw) > MAX_BODY_BYTES:
        return _json(413, {"detail": "that request is too large"})
    try:
        body = json.loads(raw) if raw.strip() else {}
        if not isinstance(body, Mapping):
            raise SettingsError("the request body is an object")
        if action == "bundle":
            settings = _settings(body)
            return Response(200, "application/zip", view.bundle(settings),
                            filename=f"release-gate-demo-{settings.release}.zip")
        handler = _ACTIONS.get(action)
        if handler is None:
            return _json(404, {"detail": "Not found"})
        return _json(200, handler(body))
    except (SettingsError, SandboxError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _json(400, {"detail": str(exc)})
