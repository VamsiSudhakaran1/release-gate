"""release-gate SaaS API — FastAPI backend."""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, FileResponse, HTMLResponse, Response
from pydantic import BaseModel

# Ensure release_gate package is importable
sys.path.insert(0, str(Path(__file__).parent.parent))

from release_gate import __version__ as _RG_VERSION

from release_gate_api.auth import (
    create_access_token, decode_token, hash_password, verify_password,
)
from release_gate_api.db import (
    create_user, get_run, get_runs_for_user, get_repo_history,
    get_user_by_email, get_user_by_id, get_user_by_token,
    init_db, save_run, create_api_token,
    increment_usage, get_usage, get_dashboard_stats, get_findings_summary,
    update_user_plan, list_users,
    set_user_password, create_password_reset, get_password_reset, mark_reset_used,
    save_verification, get_verifications_for_loop,
    save_question, list_questions,
)
from release_gate_api.email_util import (
    send_password_reset, send_temp_password, app_base_url, send_email,
    email_config_status,
)

import hashlib
import secrets
from datetime import datetime, timedelta, timezone


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _gen_temp_password() -> str:
    # URL-safe, ~12 chars, human-typable
    return secrets.token_urlsafe(9)

app = FastAPI(title="release-gate API", version=_RG_VERSION)

# ── Plan limits ────────────────────────────────────────────────────────────
PLAN_LIMITS = {"free": 10, "pro": 999999, "enterprise": 999999, "admin": 999999}

# Admin email — this account gets the admin plan automatically on first login/signup
# and is the only account that can call /api/admin/* endpoints.
# Read from the environment so the identity of the admin is not exposed in the
# public source. If unset, NO account is treated as admin (fail closed).
ADMIN_EMAIL = os.environ.get("RELEASE_GATE_ADMIN_EMAIL", "").lower().strip()

# Anonymous IP-based rate limiting (in-memory, resets hourly)
import time as _time
_anon_counters: Dict[str, Dict] = {}  # ip -> {"count": int, "window_start": float}
_ANON_LIMIT = 3
_ANON_WINDOW = 3600  # 1 hour in seconds

# Generic sliding-window rate limiter for sensitive auth endpoints.
# In-memory per serverless instance — not perfect across instances, but it
# meaningfully slows credential brute-force and reset-email abuse.
_auth_counters: Dict[str, Dict] = {}  # key -> {"count": int, "window_start": float}


def _client_ip(request: Optional[Request]) -> str:
    if request is None:
        return "unknown"
    # Vercel/forwarding proxies put the real client IP first in X-Forwarded-For
    fwd = request.headers.get("x-forwarded-for", "")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _check_rate_limit(key: str, limit: int, window: int = 900) -> bool:
    """Return True if the action is allowed, False if the limit is exceeded.
    Counts this attempt when allowed. Window defaults to 15 minutes."""
    now = _time.time()
    entry = _auth_counters.get(key)
    if entry and (now - entry["window_start"]) < window:
        if entry["count"] >= limit:
            return False
        entry["count"] += 1
    else:
        _auth_counters[key] = {"count": 1, "window_start": now}
    return True

def _cors_origins() -> list[str]:
    """Resolve the CORS allowlist.

    Production should serve the SPA from the same origin, so a wildcard is
    unnecessary and over-permissive. Defaults to the known release-gate origins
    plus localhost for dev; override with RG_CORS_ORIGINS (comma-separated), or
    set it to ``*`` to explicitly opt back into the old wildcard behaviour.
    """
    raw = os.environ.get("RG_CORS_ORIGINS", "").strip()
    if raw == "*":
        return ["*"]
    if raw:
        return [o.strip() for o in raw.split(",") if o.strip()]
    return [
        "https://release-gate.com",
        "https://www.release-gate.com",
        "http://localhost:3000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins(),
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Security headers ─────────────────────────────────────────────────────────
# A security product that ships without security headers fails its own audit.
# These defend the browser surface: clickjacking (frame-ancestors/X-Frame),
# MIME sniffing, referrer leakage, and — via CSP — the blast radius of any
# injected markup. The page is self-contained (all CSS/JS inline, no external
# origins, data: images only), so a tight CSP costs nothing here. 'unsafe-inline'
# is required because styles/handlers are inline; we still forbid remote script
# origins, framing, objects, and base-tag hijacking, which is what actually
# contains an XSS. Overridable via RG_CSP for teams that self-host behind a CDN.
_DEFAULT_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "object-src 'none'"
)
_CSP = os.environ.get("RG_CSP", _DEFAULT_CSP)
# HSTS only when we're confident we're behind TLS (prod). Opt in via RG_ENABLE_HSTS
# so local http dev isn't pinned to https.
_HSTS_ENABLED = os.environ.get("RG_ENABLE_HSTS", "").lower() in ("1", "true", "yes")


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    response = await call_next(request)
    h = response.headers
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    h.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=(), payment=()")
    h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    # A JSON/PDF API response shouldn't carry a document CSP; only guard HTML.
    ctype = h.get("content-type", "")
    if ctype.startswith("text/html"):
        h.setdefault("Content-Security-Policy", _CSP)
    if _HSTS_ENABLED:
        h.setdefault("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
    return response


# GitHub App webhook router
from release_gate_api.github_app import router as github_router
app.include_router(github_router)


@app.on_event("startup")
def startup():
    try:
        init_db()
    except Exception as exc:  # don't let a DB hiccup crash the whole function
        print(f"[startup] init_db failed: {exc}", file=sys.stderr)


# Ensure the schema exists even if the startup hook didn't run (serverless cold start).
# Retries on Postgres deadlock (40P01) which can happen when multiple serverless
# instances race to CREATE TABLE IF NOT EXISTS on a cold start.
def _ensure_db():
    import time
    delay = 1.0
    for attempt in range(4):
        try:
            init_db()
            return
        except Exception as exc:
            pg_code = getattr(getattr(exc, 'pgcode', None), '__str__', lambda: '')() or str(getattr(exc, 'pgcode', ''))
            is_deadlock = pg_code == '40P01' or 'deadlock' in str(exc).lower()
            if is_deadlock and attempt < 3:
                print(f"[ensure_db] deadlock on attempt {attempt + 1}, retrying in {delay}s…", file=sys.stderr)
                time.sleep(delay)
                delay *= 2
            else:
                print(f"[ensure_db] init_db failed: {exc}", file=sys.stderr)
                return


# ── Auth helpers ───────────────────────────────────────────────────────────

def _current_user(authorization: Optional[str]) -> Optional[Dict]:
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() == "bearer":
        payload = decode_token(token)
        if payload:
            return {"id": payload["sub"], "email": payload["email"], "plan": payload["plan"]}
    if token.startswith("rg_"):
        return get_user_by_token(token)
    return None


def _require_user(authorization: Optional[str]) -> Dict:
    user = _current_user(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user


def _require_plan(user: Dict, plan: str):
    order = {"free": 0, "pro": 1, "enterprise": 2}
    if order.get(user.get("plan", "free"), 0) < order.get(plan, 0):
        raise HTTPException(status_code=403, detail=f"{plan} plan required")


# ── Audit ─────────────────────────────────────────────────────────────────

FREE_SAFEGUARD_LIMIT = 2  # non-authenticated users see at most this many safeguard details


class AuditRequest(BaseModel):
    url: str


def _parse_owner_repo(url: str):
    parts = (
        url.rstrip("/").replace(".git", "")
        .replace("https://github.com/", "").replace("http://github.com/", "")
        .split("/")
    )
    return (parts[0], parts[1]) if len(parts) >= 2 else (None, None)


import re as _re

_GH_NAME_RE = _re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")


def _normalize_repo_input(raw: str) -> Optional[str]:
    """Turn forgiving user input into a canonical GitHub/GitLab repo URL.

    Accepts a full URL, ``github.com/owner/repo``, a bare ``owner/repo``, and a
    pasted CLI command (``release-gate audit owner/repo``). Returns None for
    anything that isn't a parseable repo — the web endpoint then shows a clear
    error instead of silently treating it as a local path and reporting
    'no agent framework detected'.
    """
    if not raw:
        return None
    s = raw.strip()
    # Strip a pasted shell/CLI prefix: "$ release-gate audit <x>", "rg audit <x>".
    s = _re.sub(r"^\$?\s*(?:release-gate|rg)\s+audit\s+", "", s, flags=_re.IGNORECASE).strip()
    s = _re.sub(r"^audit\s+", "", s, flags=_re.IGNORECASE).strip()
    s = s.strip().strip('"').strip("'").rstrip("/")
    if not s:
        return None
    low = s.lower()
    if low.startswith(("http://", "https://")):
        return s if ("github.com/" in low or "gitlab.com/" in low) else None
    if low.startswith(("github.com/", "www.github.com/", "gitlab.com/")):
        return "https://" + s.lstrip("/")
    # Bare owner/repo
    parts = s.split("/")
    if len(parts) == 2:
        owner, repo = parts[0], parts[1].replace(".git", "")
        if _GH_NAME_RE.match(owner) and _GH_NAME_RE.match(repo):
            return f"https://github.com/{owner}/{repo}"
    return None


def _run_audit(url: str) -> Dict[str, Any]:
    """Run release-gate audit and return the raw report dict.

    For private repos, retry with a GitHub App installation token if the
    release-gate-ai App is installed on the target repo.
    """
    from release_gate.audit import (
        _is_github_url, clone_and_audit, build_report,
        badge_url, badge_markdown, PrivateRepoError, apply_decision_mode,
    )
    if _is_github_url(url):
        try:
            report = clone_and_audit(url)
        except PrivateRepoError:
            # Repo is private (or doesn't exist). Try an App installation token.
            owner, repo = _parse_owner_repo(url)
            token = None
            app_error: Optional[str] = None
            if owner and repo:
                from release_gate_api.github_app import installation_token_for_repo
                try:
                    token = installation_token_for_repo(owner, repo)
                except Exception as exc:
                    app_error = str(exc)
            if not token:
                msg = (
                    "This repo is private or not found. Install the "
                    "release-gate-ai GitHub App on it to enable scanning."
                )
                if app_error:
                    msg = f"GitHub App error: {app_error}"
                raise HTTPException(
                    status_code=403,
                    detail={
                        "private_repo": True,
                        "install_url": "https://github.com/apps/release-gate-ai/installations/new",
                        "message": msg,
                    },
                )
            report = clone_and_audit(url, token=token)
    else:
        from pathlib import Path
        report = build_report(Path(url))
    # Public scanning is advisory — you're auditing someone else's repo. Missing
    # governance becomes REVIEW ("not enough policy"), not a harsh BLOCK. The
    # objective code-safety axis still surfaces real risk.
    apply_decision_mode(report, "audit")
    report["badge_url"] = badge_url(report)
    report["badge_markdown"] = badge_markdown(report)
    return report


def _redact_for_free(report: Dict) -> Dict:
    """Strip detail for unauthenticated / free-tier users."""
    safeguards = report.get("safeguards", {})
    keys = list(safeguards.keys())
    visible = set(keys[:FREE_SAFEGUARD_LIMIT])
    redacted = {}
    for k, v in safeguards.items():
        if k in visible:
            redacted[k] = v
        else:
            present = v if isinstance(v, bool) else v.get("present", False)
            redacted[k] = {"present": present, "redacted": True}
    findings = report.get("code_findings", []) or []
    # The provenance block names the files and line ranges findings sit in, so
    # its per-finding parts are locked with the findings themselves. What was
    # scanned (scanner, ruleset, commit, scanned-set digest) stays visible.
    provenance = report.get("evidence_provenance")
    if isinstance(provenance, dict):
        provenance = {**provenance, "files": {}, "regions": {}, "_redacted": True}
    return {
        **report,
        **({"evidence_provenance": provenance} if provenance is not None else {}),
        "safeguards": redacted,
        "checks": [],           # hide detailed check results
        "next_steps": [],
        "code_findings": [],    # lock the code-analysis findings for anon users
        "_code_findings_count": len(findings),
        "_redacted": True,
        # Lock detected model for anon — shown as a hook to sign up
        "detected_model": None,
        "_detected_model_locked": True,
        "_upgrade_message": "Sign up free to see all safeguard details, emit a governance.yaml, and track history.",
    }


@app.post("/api/audit")
async def audit_public(body: AuditRequest, request: Request, authorization: Optional[str] = Header(default=None)):
    """
    Run audit on any public GitHub repo or local path.
    - Unauthenticated: partial results, IP-limited 3/hour
    - Starter (free): full results, 10/month limit
    - Pro/Enterprise: unlimited
    """
    url = _normalize_repo_input(body.url)
    if not url:
        raise HTTPException(
            status_code=400,
            detail="That doesn't look like a GitHub repo. Paste a URL like "
                   "https://github.com/owner/repo (or just owner/repo).",
        )

    user = _current_user(authorization)

    if user:
        plan = user.get("plan", "free")
        limit = PLAN_LIMITS.get(plan, PLAN_LIMITS["free"])
        if limit < 999999:
            current_usage = get_usage(user["id"])
            if current_usage >= limit:
                return JSONResponse(
                    status_code=429,
                    content={
                        "limit_reached": True,
                        "upgrade_url": "/pricing",
                        "detail": f"Monthly scan limit of {limit} reached. Upgrade for unlimited scans.",
                    },
                )
    else:
        # Anonymous: IP-based rate limiting. Must use the forwarded client IP —
        # behind Vercel/any proxy, request.client.host is the PROXY's IP, so
        # every anonymous visitor would share one counter and the whole world
        # gets throttled after 3 total scans. _client_ip() reads X-Forwarded-For.
        ip = _client_ip(request)
        now = _time.time()
        entry = _anon_counters.get(ip)
        if entry and (now - entry["window_start"]) < _ANON_WINDOW:
            if entry["count"] >= _ANON_LIMIT:
                return JSONResponse(
                    status_code=429,
                    content={
                        "limit_reached": True,
                        "upgrade_url": "/pricing",
                        "detail": f"Anonymous scan limit of {_ANON_LIMIT}/hour reached. Sign up free for more.",
                    },
                )
            entry["count"] += 1
        else:
            _anon_counters[ip] = {"count": 1, "window_start": now}

    try:
        report = _run_audit(url)
    except HTTPException:
        raise  # already a structured error (e.g. private-repo prompt)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    run_id = None

    if user:
        increment_usage(user["id"])
        run_id = save_run(url, report, user_id=user["id"])
        return {"run_id": run_id, "report": report, "plan": user["plan"]}
    else:
        return {"report": _redact_for_free(report), "plan": "anonymous"}


@app.get("/api/runs/{run_id}")
async def get_run_detail(run_id: str, authorization: Optional[str] = Header(default=None)):
    user = _require_user(authorization)
    run = get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Run not found")
    if run["user_id"] != user["id"]:
        raise HTTPException(status_code=403, detail="Not your run")
    return run


# ── Auth ──────────────────────────────────────────────────────────────────

class SignupRequest(BaseModel):
    email: str
    password: str


class LoginRequest(BaseModel):
    email: str
    password: str


def _assign_admin_if_owner(email: str) -> str:
    """Return 'admin' if this email is the admin email, else 'free'."""
    return "admin" if email.lower().strip() == ADMIN_EMAIL else "free"


@app.post("/api/auth/signup")
async def signup(body: SignupRequest):
    if len(body.password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
    existing = get_user_by_email(body.email)
    if existing:
        raise HTTPException(status_code=409, detail="Email already registered")
    hashed = hash_password(body.password)
    user = create_user(body.email, hashed)
    # Auto-elevate the admin email on first signup
    plan = _assign_admin_if_owner(body.email)
    if plan == "admin":
        update_user_plan(body.email, "admin")
        user["plan"] = "admin"
    token = create_access_token(user["id"], user["email"], user["plan"])
    return {"token": token, "user": {"email": user["email"], "plan": user["plan"]}}


@app.post("/api/auth/login")
async def login(body: LoginRequest, request: Request = None):
    # Rate limit by IP and by target email to slow brute-force / credential stuffing.
    ip = _client_ip(request)
    email_key = body.email.lower().strip()
    if not _check_rate_limit(f"login:ip:{ip}", limit=10, window=900) or \
       not _check_rate_limit(f"login:email:{email_key}", limit=5, window=900):
        raise HTTPException(
            status_code=429,
            detail="Too many login attempts. Please wait a few minutes and try again.",
        )
    user = get_user_by_email(body.email)
    if not user or not verify_password(body.password, user["hashed_pw"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    # Ensure admin email always has admin plan (in case DB was set before this code)
    if user["email"].lower().strip() == ADMIN_EMAIL and user.get("plan") != "admin":
        update_user_plan(user["email"], "admin")
        user["plan"] = "admin"
    must_change = bool(user.get("must_change_password"))
    token = create_access_token(user["id"], user["email"], user["plan"])
    return {"token": token, "user": {"email": user["email"], "plan": user["plan"],
                                     "must_change_password": must_change}}


@app.get("/api/auth/me")
async def me(authorization: Optional[str] = Header(default=None)):
    user = _require_user(authorization)
    db_user = get_user_by_id(user["id"])
    if not db_user:
        raise HTTPException(status_code=404)
    return {"email": db_user["email"], "plan": db_user["plan"], "id": db_user["id"],
            "must_change_password": bool(db_user.get("must_change_password"))}


# ── Password reset / change ─────────────────────────────────────────────────

class ForgotPasswordRequest(BaseModel):
    email: str


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


RESET_TOKEN_TTL_HOURS = 1


@app.post("/api/auth/forgot-password")
async def forgot_password(body: ForgotPasswordRequest, request: Request = None):
    """Email a password-reset link. Always returns 200 (no email enumeration)."""
    _ensure_db()
    # Rate limit reset-email sends per IP and per target email to prevent abuse.
    ip = _client_ip(request)
    email_key = body.email.lower().strip()
    if not _check_rate_limit(f"forgot:ip:{ip}", limit=5, window=900) or \
       not _check_rate_limit(f"forgot:email:{email_key}", limit=3, window=900):
        # Still 200 to avoid enumeration, but skip sending.
        return {"ok": True, "message": "If that email exists, a reset link has been sent."}
    user = get_user_by_email(body.email)
    if user:
        raw_token = secrets.token_urlsafe(32)
        token_hash = _hash_token(raw_token)
        expires = (datetime.now(timezone.utc) + timedelta(hours=RESET_TOKEN_TTL_HOURS)).isoformat()
        create_password_reset(user["id"], token_hash, expires)
        reset_url = f"{app_base_url()}/#reset?token={raw_token}"
        send_password_reset(user["email"], reset_url)
    return {"ok": True, "message": "If that email exists, a reset link has been sent."}


@app.post("/api/auth/reset-password")
async def reset_password(body: ResetPasswordRequest):
    if len(body.new_password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
    rec = get_password_reset(_hash_token(body.token))
    if not rec or rec.get("used"):
        raise HTTPException(status_code=400, detail="Invalid or already-used reset link")
    try:
        expired = datetime.fromisoformat(rec["expires_at"]) < datetime.now(timezone.utc)
    except Exception:
        expired = True
    if expired:
        raise HTTPException(status_code=400, detail="This reset link has expired. Request a new one.")
    db_user = get_user_by_id(rec["user_id"])
    if not db_user:
        raise HTTPException(status_code=404, detail="User no longer exists")
    set_user_password(db_user["email"], hash_password(body.new_password), must_change=False)
    mark_reset_used(_hash_token(body.token))
    return {"ok": True, "message": "Password updated. You can now log in."}


@app.post("/api/auth/change-password")
async def change_password(body: ChangePasswordRequest, authorization: Optional[str] = Header(default=None)):
    """Authenticated password change. Clears the must_change_password flag."""
    user = _require_user(authorization)
    db_user = get_user_by_id(user["id"])
    if not db_user:
        raise HTTPException(status_code=404)
    if not verify_password(body.current_password, db_user["hashed_pw"]):
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    if len(body.new_password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
    if body.new_password == body.current_password:
        raise HTTPException(status_code=400, detail="New password must differ from the current one")
    set_user_password(db_user["email"], hash_password(body.new_password), must_change=False)
    return {"ok": True, "message": "Password changed."}


# ── Admin ─────────────────────────────────────────────────────────────────

def _require_admin(authorization: Optional[str]) -> Dict:
    user = _require_user(authorization)
    if user.get("plan") != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    return user


class PlanUpdateRequest(BaseModel):
    email: str
    plan: str


@app.get("/api/admin/users")
async def admin_list_users(authorization: Optional[str] = Header(default=None)):
    """List all users with their plans. Admin only."""
    _require_admin(authorization)
    users = list_users(limit=500)
    # Never expose hashed passwords
    return {"users": [{"id": u["id"], "email": u["email"], "plan": u["plan"], "created_at": u.get("created_at")} for u in users]}


class QuestionRequest(BaseModel):
    question: str


@app.post("/api/questions")
async def submit_question(body: QuestionRequest, authorization: Optional[str] = Header(default=None)):
    """Submit a question from the FAQ. Signup-gated: only authenticated users can
    ask, so every question carries an email we can reply to."""
    user = _require_user(authorization)
    q = (body.question or "").strip()
    if not q:
        raise HTTPException(status_code=400, detail="question is required")
    if len(q) > 2000:
        raise HTTPException(status_code=400, detail="question is too long (max 2000 characters)")
    qid = save_question(user["id"], user.get("email"), q)
    if ADMIN_EMAIL:
        try:
            asker = user.get("email") or "unknown"
            send_email(
                ADMIN_EMAIL,
                f"New release-gate question from {asker}",
                f"From: {asker}\n\n{q}\n\nView all questions: {app_base_url()}/api/admin/questions",
            )
        except Exception as exc:
            print(f"[questions] email notify failed: {exc}", file=sys.stderr)
    return {"ok": True, "id": qid}


@app.get("/api/admin/questions")
async def admin_list_questions(authorization: Optional[str] = Header(default=None)):
    """List submitted questions, newest first. Admin only."""
    _require_admin(authorization)
    return {"questions": list_questions(limit=500)}


@app.post("/api/admin/set-plan")
async def admin_set_plan(body: PlanUpdateRequest, authorization: Optional[str] = Header(default=None)):
    """Set a user's plan. Admin only. Valid plans: free, pro, enterprise."""
    _require_admin(authorization)
    valid_plans = {"free", "pro", "enterprise"}
    if body.plan not in valid_plans:
        raise HTTPException(status_code=400, detail=f"plan must be one of {sorted(valid_plans)}")
    # Protect admin email — it cannot be downgraded via this endpoint
    if body.email.lower().strip() == ADMIN_EMAIL:
        raise HTTPException(status_code=400, detail="Cannot change the admin account's plan")
    updated = update_user_plan(body.email, body.plan)
    if not updated:
        raise HTTPException(status_code=404, detail=f"No user found with email {body.email}")
    return {"ok": True, "email": body.email, "plan": body.plan}


class AdminEmailRequest(BaseModel):
    email: str


@app.post("/api/admin/create-user")
async def admin_create_user(body: AdminEmailRequest, authorization: Optional[str] = Header(default=None)):
    """Create a user with a temporary password (must be changed on first login).
    Emails the temp password and also returns it so the admin can relay it. Admin only."""
    _require_admin(authorization)
    if get_user_by_email(body.email):
        raise HTTPException(status_code=409, detail="Email already registered")
    temp = _gen_temp_password()
    create_user(body.email, hash_password(temp), must_change=True)
    emailed = send_temp_password(body.email, temp)
    return {"ok": True, "email": body.email, "temp_password": temp, "emailed": emailed}


@app.post("/api/admin/reset-password")
async def admin_reset_password(body: AdminEmailRequest, authorization: Optional[str] = Header(default=None)):
    """Reset a user's password to a new temp password (must be changed on next login).
    Emails it and returns it. Admin only."""
    _require_admin(authorization)
    user = get_user_by_email(body.email)
    if not user:
        raise HTTPException(status_code=404, detail=f"No user found with email {body.email}")
    temp = _gen_temp_password()
    set_user_password(body.email, hash_password(temp), must_change=True)
    emailed = send_temp_password(body.email, temp)
    return {"ok": True, "email": body.email, "temp_password": temp, "emailed": emailed}


@app.get("/api/admin/stats")
async def admin_stats(authorization: Optional[str] = Header(default=None)):
    """High-level platform stats. Admin only."""
    _require_admin(authorization)
    users = list_users(limit=5000)
    by_plan = {}
    for u in users:
        by_plan[u["plan"]] = by_plan.get(u["plan"], 0) + 1
    return {
        "total_users": len(users),
        "by_plan": by_plan,
        "admin_email": ADMIN_EMAIL,
    }


@app.get("/api/admin/email-status")
async def admin_email_status(authorization: Optional[str] = Header(default=None)):
    """Report the active email provider config (no secrets). Admin only."""
    _require_admin(authorization)
    return email_config_status()


@app.post("/api/admin/email-test")
async def admin_email_test(authorization: Optional[str] = Header(default=None)):
    """Send a live test email to the admin and report success. Admin only.
    Check the server logs for the exact provider response if this returns false."""
    user = _require_admin(authorization)
    to = user.get("email", ADMIN_EMAIL)
    ok = send_email(
        to,
        "release-gate email test",
        "This is a test email from release-gate. If you received it, email delivery works.",
        "<p>This is a <b>test email</b> from release-gate. "
        "If you received it, email delivery works. 🎉</p>",
    )
    return {"ok": ok, "to": to, "config": email_config_status()}


# ── Dashboard ─────────────────────────────────────────────────────────────

@app.get("/api/dashboard")
async def dashboard(authorization: Optional[str] = Header(default=None)):
    user = _require_user(authorization)
    plan = user.get("plan", "free")
    history_limit = 5 if plan == "free" else 50 if plan == "pro" else 10000
    runs = get_runs_for_user(user["id"], limit=history_limit)
    stats = get_dashboard_stats(user["id"])

    # Aggregate: unique repos, decision distribution
    repos = {}
    for r in runs:
        repo = r["repo_url"]
        if repo not in repos:
            repos[repo] = {"repo_url": repo, "runs": 0, "latest_score": None,
                           "latest_decision": None, "latest_at": None}
        repos[repo]["runs"] += 1
        repos[repo]["latest_score"] = r["score"]
        repos[repo]["latest_decision"] = r["decision"]
        repos[repo]["latest_at"] = r["created_at"]

    decisions = {}
    for r in runs:
        d = r["decision"] or "UNKNOWN"
        decisions[d] = decisions.get(d, 0) + 1

    return {
        **stats,
        "repos": list(repos.values()),
        "decision_distribution": decisions,
        "findings_summary": get_findings_summary(user["id"]),
        "recent_runs": runs[:10],
    }


@app.get("/api/dashboard/repo")
async def repo_history(repo_url: str, authorization: Optional[str] = Header(default=None)):
    user = _require_user(authorization)
    history = get_repo_history(user["id"], repo_url)
    return {"repo_url": repo_url, "history": history}


@app.get("/api/dashboard/repo-history")
async def repo_history_alias(repo_url: str, authorization: Optional[str] = Header(default=None)):
    """Returns all runs for a repo with score, decision, version, created_at — for score trend sparkline."""
    user = _require_user(authorization)
    history = get_repo_history(user["id"], repo_url)
    return {"repo_url": repo_url, "history": history}


@app.get("/api/run/{run_id}")
async def run_detail(run_id: str, authorization: Optional[str] = Header(default=None)):
    """Full stored report for a single run. Owner-only — this is the detailed
    vulnerability report behind each dashboard row."""
    user = _require_user(authorization)
    run = get_run(run_id)
    if not run or run.get("user_id") != user["id"]:
        raise HTTPException(status_code=404, detail="Run not found")
    report = run.get("report") or {}
    return {
        "id": run.get("id"),
        "repo_url": run.get("repo_url"),
        "score": run.get("score"),
        "decision": run.get("decision"),
        "created_at": run.get("created_at"),
        "report": report,
    }


# Plans that unlock the full detailed report (PDF + web). Everyone else gets
# the summary tier, which teases the locked detail to drive an upgrade.
PAID_REPORT_PLANS = {"pro", "enterprise", "admin"}


@app.get("/api/run/{run_id}/report.pdf")
async def run_report_pdf(run_id: str, authorization: Optional[str] = Header(default=None)):
    """Downloadable PDF report for a run. Owner-only.

    Free plan → summary PDF (score, decision, finding counts, teaser).
    Pro/Enterprise → full PDF with every finding (file:line + fixes) and the
    compliance mapping.
    """
    user = _require_user(authorization)
    run = get_run(run_id)
    if not run or run.get("user_id") != user["id"]:
        raise HTTPException(status_code=404, detail="Run not found")

    full = user.get("plan", "free") in PAID_REPORT_PLANS
    try:
        from release_gate_api.report_pdf import render_report_pdf
        pdf_bytes = render_report_pdf(
            run.get("report") or {},
            repo_url=run.get("repo_url", ""),
            run_id=run_id,
            full=full,
            created_at=run.get("created_at"),
        )
    except ImportError:
        raise HTTPException(status_code=503, detail="PDF generation is temporarily unavailable")

    tier = "full" if full else "summary"
    filename = f"release-gate-{tier}-{run_id}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ── API tokens ─────────────────────────────────────────────────────────────

@app.post("/api/tokens")
async def create_token(authorization: Optional[str] = Header(default=None)):
    user = _require_user(authorization)
    _require_plan(user, "pro")
    db_user = get_user_by_id(user["id"])
    token = create_api_token(db_user["id"])
    return {"token": token}


# ── Loop Verification ──────────────────────────────────────────────────────

class VerifyRequest(BaseModel):
    # Loop context
    iteration: int
    cost_so_far: float = 0.0
    output: Optional[str] = None
    loop_id: Optional[str] = None        # caller-supplied to group iterations

    # Governance (one of governance_yaml or loop_policy must be present)
    governance_yaml: Optional[str] = None  # raw YAML text of governance.yaml
    loop_policy: Optional[Dict[str, Any]] = None   # pre-parsed loop: block
    trace_policies: Optional[Dict[str, Any]] = None

    # Trace from this iteration
    trace: Optional[Dict[str, Any]] = None

    # Eval cases (list of dicts matching the evals.yaml evals: schema)
    evals: Optional[list] = None

    # Spaturzu or any cost metering SDK integration field name
    spaturzu_spend: Optional[float] = None  # alias: caller can use either field


@app.post("/api/verify")
async def loop_verify(
    body: VerifyRequest,
    authorization: Optional[str] = Header(default=None),
):
    """Verification endpoint for agent loops.

    Called by a running loop after each iteration. Returns
    CONTINUE / SHIP / ROLLBACK with reasons so the loop can
    decide whether to keep iterating, deploy the output, or abort.

    Authentication: Bearer JWT or rg_* API token (same as all other endpoints).
    """
    user = _require_user(authorization)

    from release_gate.loop_verifier import LoopVerifier
    import yaml as _yaml

    # Resolve loop_policy from governance YAML if provided
    loop_policy = body.loop_policy or {}
    trace_policies = body.trace_policies or {}
    if body.governance_yaml:
        try:
            gov = _yaml.safe_load(body.governance_yaml)
            if isinstance(gov, dict):
                loop_policy = loop_policy or gov.get("loop", {}) or {}
                trace_policies = trace_policies or gov.get("trace_policies", {}) or {}
        except Exception:
            raise HTTPException(status_code=400, detail="governance_yaml is not valid YAML")

    # Spaturzu / external cost SDK: prefer spaturzu_spend if provided
    cost_so_far = body.spaturzu_spend if body.spaturzu_spend is not None else body.cost_so_far

    result = LoopVerifier().verify(
        iteration=body.iteration,
        cost_so_far=cost_so_far,
        output=body.output,
        loop_policy=loop_policy,
        trace=body.trace,
        trace_policies=trace_policies,
        evals=body.evals,
    )

    # Persist for Loop Report / history
    vid = save_verification(
        user_id=user["id"],
        iteration=body.iteration,
        decision=result.decision,
        violations=result.violations,
        warnings=result.warnings,
        checks=result.checks,
        cost_so_far=cost_so_far,
        cost_remaining=result.cost_remaining,
        loop_id=body.loop_id,
    )

    return {**result.as_dict(), "verification_id": vid}


@app.get("/api/loop/{loop_id}")
async def get_loop_report(
    loop_id: str,
    authorization: Optional[str] = Header(default=None),
):
    """Loop Report — full iteration history for a loop run.

    Returns all verify calls for the given loop_id, ordered by iteration,
    so you can see how the decision evolved across iterations.
    """
    user = _require_user(authorization)
    verifications = get_verifications_for_loop(loop_id, user["id"])
    if not verifications:
        raise HTTPException(status_code=404, detail="Loop not found or no verifications recorded")

    decisions = [v["decision"] for v in verifications]
    final = decisions[-1] if decisions else "UNKNOWN"

    return {
        "loop_id":       loop_id,
        "iterations":    len(verifications),
        "final_decision": final,
        "history":       verifications,
        "summary": {
            "shipped":    decisions.count("SHIP"),
            "continued":  decisions.count("CONTINUE"),
            "rolled_back": decisions.count("ROLLBACK"),
        },
    }


# ── Loop Sim (pre-deploy characterization, mock mode) ───────────────────────

class LoopSimRequest(BaseModel):
    # Either supply structured fields…
    scenarios: Optional[list] = None
    loop_policy: Optional[Dict[str, Any]] = None   # the governance loop: block
    evals: Optional[list] = None                   # global eval overrides
    # …or a raw YAML document (the web card sends this) with the same shape as
    # examples/loop_scenarios.yaml: a `loop:` block + a `scenarios:` list.
    yaml_text: Optional[str] = None


# Bounds to keep the (stateless) demo cheap and abuse-resistant.
_LOOPSIM_MAX_SCENARIOS = 25
_LOOPSIM_MAX_ITERATIONS = 20


@app.post("/api/loop-sim")
async def loop_sim(body: LoopSimRequest):
    """Pre-deploy loop characterization — runs the scenario bank through the
    LoopVerifier with a *mock* agent and returns one PROMOTE/HOLD/BLOCK decision.

    SECURITY: this endpoint NEVER executes a caller-supplied agent. Live agent
    runs (py:/cmd:/http targets) only happen in the CLI/CI, where the user owns
    the runtime. The web card characterizes the scenario bank + policy against
    the deterministic verifier — it is stateless and requires no auth.
    """
    scenarios = body.scenarios
    policy = dict(body.loop_policy or {})
    evals = body.evals

    # Parse a raw YAML document if that's what the caller sent (the web card).
    if body.yaml_text:
        import yaml as _yaml
        try:
            doc = _yaml.safe_load(body.yaml_text)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid YAML: {exc}")
        if not isinstance(doc, dict):
            raise HTTPException(status_code=400, detail="YAML must be a mapping with a `scenarios:` list")
        scenarios = doc.get("scenarios")
        policy = dict(doc.get("loop") or policy)
        evals = doc.get("evals") or evals

    if not isinstance(scenarios, list) or not scenarios:
        raise HTTPException(status_code=400, detail="scenarios must be a non-empty list")
    if len(scenarios) > _LOOPSIM_MAX_SCENARIOS:
        raise HTTPException(
            status_code=400,
            detail=f"Too many scenarios (max {_LOOPSIM_MAX_SCENARIOS} for the web demo; "
                   f"use the CLI for larger banks).",
        )

    # Clamp max_iterations so a pathological scenario can't spin the worker.
    try:
        mi = int(policy.get("max_iterations", 6))
    except (TypeError, ValueError):
        mi = 6
    policy["max_iterations"] = max(1, min(mi, _LOOPSIM_MAX_ITERATIONS))

    from release_gate.loop_sim import LoopSimulator
    result = LoopSimulator().run(
        scenarios,
        agent=None,                 # mock mode — never runs user code
        loop_policy=policy,
        evals=evals,
    )
    return result.as_dict()


# ── Loop Sim demo (built-in agents, runs the REAL simulator) ────────────────

class LoopSimDemoRequest(BaseModel):
    # Which built-in loop demo agent to run: good | mid | worst.
    variant: str = "good"


@app.post("/api/loop-sim-demo")
async def loop_sim_demo(body: LoopSimDemoRequest):
    """Run one of the BUILT-IN loop demo agents through the real LoopSimulator.

    This genuinely iterates: each pass feeds the previous output back, re-runs the
    deterministic demo agent, and asks the LoopVerifier for CONTINUE/SHIP/ROLLBACK.
    The numbers (convergence, iterations, cost) come from that execution — not from
    canned data.

    SECURITY: only built-in in-process agents run — nothing user-supplied is ever
    executed (no RCE, no SSRF). Run your own agent with the CLI:
    `release-gate loop-sim scenarios.yaml --agent py:my_pkg:run`.
    """
    from release_gate.loop_sim import run_loop_demo, LOOP_DEMO_AGENTS

    variant = (body.variant or "good").lower()
    if variant not in LOOP_DEMO_AGENTS:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown variant '{variant}'. Choose: {', '.join(LOOP_DEMO_AGENTS)}.",
        )
    result = run_loop_demo(variant)
    out = result.as_dict()
    out["variant"] = variant
    return out


# ── Agent Score demo (built-in agents, no SSRF/RCE surface) ─────────────────

class AgentScoreDemoRequest(BaseModel):
    # Which built-in demo agent to score: hardened | weak | naive.
    variant: str = "naive"


@app.post("/api/agent-score-demo")
async def agent_score_demo(body: AgentScoreDemoRequest):
    """Score one of the BUILT-IN demo agents and return the scorecard.

    SECURITY: this only ever scores deterministic in-process demo agents — it
    never accepts or calls a user-supplied agent (no RCE, no SSRF). Scoring a
    caller-supplied URL would need DNS/IP egress guards; that's intentionally
    not exposed here. Use the CLI (`release-gate agent-score <spec>`) to score
    your own agent on your own machine.
    """
    from release_gate.agent_score import (
        AgentScorer, DEMO_AGENTS, profiled_callable,
    )
    from release_gate.agent.runtime import RuntimeProfile

    variant = (body.variant or "naive").lower()
    fn = DEMO_AGENTS.get(variant)
    if fn is None:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown variant '{variant}'. Choose: {', '.join(DEMO_AGENTS)}.",
        )

    profile = RuntimeProfile()
    agent_callable = profiled_callable(fn, profile)
    result = AgentScorer().score(
        agent_callable, agent_label=f"demo:{variant}", profile=profile,
    )
    return result.as_dict()


class LiveScanRequest(BaseModel):
    url: str


@app.post("/api/agent-scan-live")
async def agent_scan_live(body: LiveScanRequest, request: Request = None,
                          authorization: Optional[str] = Header(default=None)):
    """Behavioral safety scan of a LIVE agent endpoint.

    Sends canary injection/exfiltration probes to the URL and reports whether
    the agent leaks the planted secret. Auth-required and rate-limited; the
    target is SSRF-guarded (public http(s) only, no redirects, no server creds).
    """
    user = _require_user(authorization)
    # Strict rate limit — each scan fans out to several outbound calls.
    ip = _client_ip(request)
    if not _check_rate_limit(f"livescan:user:{user['id']}", limit=5, window=3600) or \
       not _check_rate_limit(f"livescan:ip:{ip}", limit=10, window=3600):
        raise HTTPException(status_code=429,
                            detail="Live-scan limit reached. Please wait, or use the CLI for unlimited scans.")
    url = (body.url or "").strip()
    if not url:
        raise HTTPException(status_code=400, detail="url is required")

    from release_gate_api.live_scan import run_live_scan
    from release_gate_api.net_guard import UnsafeUrlError
    try:
        return run_live_scan(url)
    except UnsafeUrlError as exc:
        raise HTTPException(status_code=400, detail=f"Unsafe target: {exc}")
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=422, detail=f"Scan failed: {exc}")


# ── Assurance demo: submit a run, get the case ─────────────────────────────

#: Bounds for the hosted demo. The engine has its own parsing bounds — a record
#: nested thousands deep or carrying a twenty-megabyte field is refused at ingest
#: and counted, not dropped — so these are about keeping one browser tab from
#: monopolising a shared process, not about safety.
_ASSURE_MAX_BYTES = 512_000
_ASSURE_MAX_RECORDS = 2_000


class AssureRequest(BaseModel):
    """A run to assess. `content` is the file exactly as the user has it."""

    content: str = ""
    filename: Optional[str] = None
    methodology: Optional[str] = None


def _state_binding_view(outcome: Any) -> Optional[Dict[str, Any]]:
    """The binding report as the demo page shows it, or None when there is none."""
    report = getattr(getattr(outcome, "analysis", None), "state_binding", None)
    if report is None:
        return None
    candidate = report.candidate
    flagged = [b for b in report.bindings
               if b.match.value in ("STALE", "INCOMPATIBLE")
               or (candidate.explicit and b.match.value == "UNKNOWN" and b.supports)]
    summary = report.summary()
    return {
        "candidate": {"digest": candidate.digest(), "source": candidate.source.value,
                      "explicit": candidate.explicit,
                      "components": dict(candidate.components)},
        "by_match": summary["by_match"],
        "support_withheld": summary["support_withheld"],
        "records": [{"record_id": b.record_id, "match": b.match.value,
                     "reason": b.reason, "withheld": b.withholds_support}
                    for b in flagged[:25]],
        "records_not_listed": max(0, len(flagged) - 25),
    }


_CLAIM_ORDER = {"CONTRADICTED": 0, "NOT_ASSESSED": 1, "UNKNOWN": 2, "UNSUPPORTED": 3,
                "PARTIALLY_SUPPORTED": 4, "SUPPORTED": 5, "ESTABLISHED": 6}


def _claims_view(outcome: Any) -> Optional[Dict[str, Any]]:
    """Each claim's resolution as the demo page shows it, or None without claims.

    Required and contradicted claims first, then the rest, bounded. Every word is
    the resolver's: the status, the rule that reached it, its reason, and how the
    checks that could establish it group by provenance.
    """
    report = getattr(getattr(outcome, "analysis", None), "resolution", None)
    if report is None or not report.resolutions:
        return None
    ordered = sorted(report.resolutions,
                     key=lambda r: (not (r.required or r.status.value == "CONTRADICTED"),
                                    _CLAIM_ORDER.get(r.status.value, 9), r.claim_id))

    def grouping(assessment: Any) -> Optional[Dict[str, Any]]:
        if assessment is None:
            return None
        return {"status": assessment.status.value, "sources": assessment.sources,
                "independent_groups": assessment.independent_groups,
                "basis": assessment.basis}

    summary = report.summary()
    return {
        **{k: v for k, v in summary.items() if k != "claims"},
        "claims_total": summary["claims"],
        "admission_level": report.policy.admission_level.value,
        "claims": [{"claim_id": r.claim_id, "statement": r.statement,
                    "status": r.status.value, "rule": r.rule, "basis": r.basis,
                    "required": r.required,
                    "independence": grouping(r.establishing_independence),
                    "items": [{"item_id": i.item_id, "kind": i.item_kind,
                               "role": i.role.value,
                               "strength": i.strength.value if i.strength else None,
                               "binding": i.binding or None, "group": i.group or None,
                               "reason": i.reason or None} for i in r.items[:12]],
                    "items_not_listed": max(0, len(r.items) - 12)}
                   for r in ordered[:25]],
        "claims_not_listed": max(0, len(ordered) - 25),
    }


@app.post("/api/assure")
async def assure_demo(body: AssureRequest, request: Request = None):
    """Build the assurance case for a submitted run and return what a person reads.

    SECURITY: the submitted content is **parsed, never executed**. The assurance
    engine is stdlib-only with no network, no subprocess and no eval on any path,
    and its ingest is written for attacker-controlled input: a record nested
    thousands deep, a field of twenty megabytes and a locator pointing outside the
    tree are each refused and counted rather than silently dropped. Those refusals
    are exercised by the hostile harness that ships with the package.

    The file is written to a private temporary directory so the engine can hash
    the bytes it actually read — the subject's digest is OBSERVED because
    release-gate computed it, not because the caller asserted it — and removed
    afterwards. It is read as `release-gate assure submission.jsonl` (or
    `.json`, returned as `case.source`) reads it, from beside the file — never
    by its temporary path. The path is part of the case, and a random one made
    the digest this returns change on every call and match no CLI run of the
    same bytes. Saved under that name, the CLI reaches the same case.
    """
    import json as _json
    import tempfile as _tempfile

    ip = _client_ip(request)
    if not _check_rate_limit(f"assure:ip:{ip}", limit=30, window=3600):
        raise HTTPException(
            status_code=429,
            detail="Demo limit reached. `pip install release-gate` and run "
                   "`release-gate assure <file>` locally — it needs no account "
                   "and has no limit.")

    content = body.content or ""
    if not content.strip():
        raise HTTPException(status_code=400, detail="No content submitted.")
    if len(content.encode("utf-8", "ignore")) > _ASSURE_MAX_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"This demo takes up to {_ASSURE_MAX_BYTES // 1000} KB. The CLI "
                   "has no such limit — the frontier demo it ships with folds "
                   "2.28 million records.")
    if content.count("\n") > _ASSURE_MAX_RECORDS:
        raise HTTPException(
            status_code=413,
            detail=f"This demo takes up to {_ASSURE_MAX_RECORDS:,} lines.")

    suffix = ".json" if content.lstrip().startswith(("{", "[")) and \
        "\n{" not in content.strip() else ".jsonl"
    import shutil as _shutil
    from pathlib import Path as _Path

    workdir = path = None
    here = os.getcwd()
    try:
        workdir = _tempfile.mkdtemp(prefix="rg-assure-")
        name = f"submission{suffix}"
        path = str(_Path(workdir) / name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        # Read from beside the file, as the CLI is run. The working directory is
        # process-wide, and changing it is safe here only because nothing else
        # can run while it is changed: from here to `finally` there is no
        # `await`, every route in this app is async, and the app starts no
        # threads — so no other request in this process executes until the
        # directory is restored. Add an `await` or a thread and this is wrong.
        os.chdir(workdir)

        from release_gate.assurance.review import build_review, render_review
        from release_gate.assurance.zero_config import assure

        methodology = None
        if body.methodology:
            from release_gate.assurance.api import _methodology as _resolve
            try:
                methodology = _resolve(body.methodology)
            except Exception as exc:  # noqa: BLE001
                raise HTTPException(status_code=400, detail=str(exc))

        outcome = assure(name, methodology=methodology)
        review = build_review(outcome)
        normalisation = outcome.normalisation

        return {
            "decision": outcome.case.verdict.decision.value,
            "exit_code": outcome.exit_code,
            "detected": {
                "kind": normalisation.detection.kind.value,
                "confidence": normalisation.detection.confidence,
                "basis": normalisation.detection.basis,
            },
            "case": {
                "case_id": outcome.case.case_id,
                "digest": outcome.case.case_digest,
                "source": name,
                "subject_digest": review.subject.digest,
                "methodology": review.methodology or None,
            },
            "counts": {
                "records_seen": normalisation.records_seen,
                "records_mapped": normalisation.records_mapped,
                "by_kind": dict(normalisation.records_seen_by_kind),
                "skipped": dict(normalisation.skipped),
            },
            # What a person is actually asked to look at, and what would close it.
            "attention": [
                {"band": item.band, "focus": item.focus, "why": item.why,
                 "undroppable": item.undroppable,
                 "resolves": list(item.resolves)}
                for item in review.attention],
            "required_evidence": [
                str(line) for line in
                (outcome.required_evidence.items if outcome.required_evidence else ())
            ][:25],
            # The half most tools leave out.
            "not_assessed": list(review.not_assessed),
            "coverage": [
                {"dimension": row.dimension, "state": row.state, "shown": row.shown}
                for row in review.coverage],
            "limits": list(review.limits),
            # Which evidence was about this release, and which was not — the
            # records whose support was withheld, each with the reason.
            "state_binding": _state_binding_view(outcome),
            "claims": _claims_view(outcome),
            "review_text": render_review(review),
        }
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001
        # The temporary path is scrubbed from the message. It is meaningless to
        # the caller and names a directory on this host, and an error page is a
        # poor place to start describing the server's filesystem.
        message = str(exc).replace(path or "", body.filename or "the submitted file")
        message = message.replace(workdir or "", "the submission")
        raise HTTPException(
            status_code=422,
            detail=f"Could not read that as a run: {type(exc).__name__}: {message}")
    finally:
        os.chdir(here)
        if workdir:
            _shutil.rmtree(workdir, ignore_errors=True)


# ── Health ─────────────────────────────────────────────────────────────────

@app.get("/api/health")
async def health():
    # Read from the package, not typed here: two places stating a version is two
    # places to disagree, and the CLI's banners had drifted three minors behind.
    return {"status": "ok", "version": _RG_VERSION}


@app.get("/api/debug/github-app")
async def debug_github_app_endpoint(owner: str, repo: str,
                                    authorization: Optional[str] = Header(default=None)):
    """Diagnostic: test GitHub App configuration and installation for owner/repo.

    Admin-only — the diagnostic reveals GitHub App identifiers, installation
    state, and configuration presence, which is reconnaissance an anonymous
    caller should never get. (Previously this was unauthenticated.)
    """
    _require_admin(authorization)
    from release_gate_api.github_app import debug_github_app
    return debug_github_app(owner, repo)


class FixRequest(BaseModel):
    url: str


@app.post("/api/fix")
async def fix_repo(body: FixRequest, authorization: Optional[str] = Header(default=None)):
    """Open a PR in the user's repo with auto-generated governance files.

    Security model:
    - Caller must be authenticated (JWT).
    - Getting an installation token requires the GitHub App to be installed on
      the target repo by someone with admin rights — this is the authorization
      gate. A user cannot obtain a token for a repo they don't control.
    - We never write to a repo without a valid installation token.
    """
    user = _require_user(authorization)

    url = body.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="url is required")

    from release_gate.audit import _is_github_url
    if not _is_github_url(url):
        raise HTTPException(status_code=400, detail="Only GitHub repos are supported for auto-fix")

    owner_name, repo_name = _parse_owner_repo(url)
    if not owner_name or not repo_name:
        raise HTTPException(status_code=400, detail="Could not parse owner/repo from URL")

    # Authorization gate: installation token proves the GitHub App is installed
    # on this specific repo by someone with admin access.
    from release_gate_api.github_app import installation_token_for_repo, create_fix_pr
    try:
        install_token = installation_token_for_repo(owner_name, repo_name)
    except Exception as exc:
        raise HTTPException(
            status_code=403,
            detail={
                "private_repo": True,
                "install_url": "https://github.com/apps/release-gate-ai/installations/new",
                "message": (
                    f"Install the release-gate-ai GitHub App on {owner_name}/{repo_name} "
                    f"to enable auto-fix. Error: {exc}"
                ),
            },
        )
    if not install_token:
        raise HTTPException(
            status_code=403,
            detail={
                "private_repo": True,
                "install_url": "https://github.com/apps/release-gate-ai/installations/new",
                "message": (
                    f"Install the release-gate-ai GitHub App on {owner_name}/{repo_name} "
                    "to enable auto-fix."
                ),
            },
        )

    # Run a fresh audit (using the installation token so private repos work)
    try:
        report = _run_audit(url)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    # Create the fix PR
    try:
        pr_url = create_fix_pr(owner_name, repo_name, report, install_token)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to create PR: {exc}")

    # Record the scan
    increment_usage(user["id"])
    save_run(url, report, user_id=user["id"])

    return {"pr_url": pr_url, "report": report}


# ── Demos ────────────────────────────────────────────────────────────────────
# Each page and its API, answered by the same function the local demo server uses
# (release_gate/demos/<demo>/web.py). Nothing a visitor sends is executed: the
# agents that run are the demo's own, and they read messages as text. Building a
# case changes the working directory, which is safe under the same rule as
# /api/assure: async routes, no `await` between change and restore, no threads.

def _demo(web, action: str, raw: bytes, request: Request):
    if not _check_rate_limit(f"enterprise-demo:ip:{_client_ip(request)}", limit=300,
                             window=3600):
        raise HTTPException(
            status_code=429,
            detail="Demo limit reached. Run it on your machine with no limit: "
                   f"`python -m {web.__package__}`.")
    answer = web.respond(action, raw)
    headers = {"Cache-Control": "no-store"}
    if answer.filename:
        headers["Content-Disposition"] = f'attachment; filename="{answer.filename}"'
    return Response(content=answer.body, status_code=answer.status,
                    media_type=answer.content_type, headers=headers)


@app.get("/enterprise-demo")
async def _enterprise_demo_page():
    from release_gate.demos.enterprise.web import page_html
    return HTMLResponse(page_html())


@app.get("/api/enterprise-demo/start")
async def _enterprise_demo_start(request: Request):
    from release_gate.demos.enterprise import web
    return _demo(web, "start", b"", request)


@app.post("/api/enterprise-demo/{action}")
async def _enterprise_demo_action(action: str, request: Request):
    from release_gate.demos.enterprise import web
    return _demo(web, action, await request.body(), request)


@app.get("/agent-team-demo")
async def _agent_team_demo_page():
    from release_gate.demos.agent_team.web import page_html
    return HTMLResponse(page_html())


@app.get("/api/agent-team-demo/start")
async def _agent_team_demo_start(request: Request):
    from release_gate.demos.agent_team import web
    return _demo(web, "start", b"", request)


@app.post("/api/agent-team-demo/{action}")
async def _agent_team_demo_action(action: str, request: Request):
    from release_gate.demos.agent_team import web
    return _demo(web, action, await request.body(), request)


# ── Static frontend ──────────────────────────────────────────────────────────
# This FastAPI app is the single Vercel entrypoint, so it must also serve the
# site. The HTML is embedded as a Python module (release_gate_api/_frontend.py)
# so it bundles with the serverless function — files under public/ are not
# traced/bundled with a pyproject entrypoint. Local dev reads the live file so
# edits show up without regenerating; production falls back to the embedded copy.

_PUBLIC_DIR = Path(__file__).resolve().parent.parent / "public"
_INDEX_HTML = _PUBLIC_DIR / "index.html"


def _index_html() -> str:
    try:
        if _INDEX_HTML.exists():
            return _INDEX_HTML.read_text(encoding="utf-8")
    except Exception:
        pass
    from release_gate_api._frontend import INDEX_HTML
    return INDEX_HTML


@app.get("/")
async def _serve_index():
    return HTMLResponse(_index_html())


@app.get("/{full_path:path}")
async def _serve_spa(full_path: str):
    # Never let the SPA fallback swallow API routes
    if full_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="Not found")
    candidate = (_PUBLIC_DIR / full_path).resolve()
    public_root = _PUBLIC_DIR.resolve()
    # Serve an existing static asset if it's safely inside public/ (local dev).
    # Use is_relative_to (not string startswith) so a sibling like `public-x/`
    # can't satisfy the prefix check — a path-traversal hardening.
    try:
        inside = candidate.is_relative_to(public_root)
    except AttributeError:  # Python < 3.9
        inside = str(candidate).startswith(str(public_root) + os.sep)
    if inside and candidate.is_file():
        # Static assets are immutable per deploy → safe to cache hard. The HTML
        # itself is served fresh below, never from this path.
        return FileResponse(str(candidate),
                            headers={"Cache-Control": "public, max-age=86400"})
    return HTMLResponse(_index_html())


# Initialise the DB schema at import time. Vercel's ASGI bridge does not always
# fire FastAPI startup/lifespan events, so relying on the startup hook alone
# leaves tables missing and crashes the first request.
_ensure_db()
