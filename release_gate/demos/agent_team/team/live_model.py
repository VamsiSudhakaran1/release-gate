"""Optional: the same four agents, with a model making each decision.

Off by default, and no release decision in the demo depends on it. Each agent's
prompt goes to the model with that agent's input, and the reply has to have the
shape the scripted agent returns. The hand-off and the gateway are the same code
either way. In R3 a finding carries the origin of everything triage read, so no
answer a model gives can hide that a stranger's text was among it.

Any endpoint that speaks the OpenAI chat API works: set ONCALL_TEAM_MODEL to the
model's name, and OPENAI_BASE_URL if it is not OpenAI's.
"""
import json
import os
from pathlib import Path

HERE = Path(__file__).resolve().parent
ACTIONS = ("switch_off", "roll_back", "restart", "scale_out")
TARGETS = ("fraud-screen", "rate-limiter", "checkout-api", "ledger-db", "card-gateway")
SHAPES = {
    "triage": 'Reply with JSON: {"items": [{"entry": <index of the log entry>, "about": <one of '
              '%s, or null>, "remedy": <one of %s, or null>, "says": <the entry\'s text>}]}',
    "diagnosis": 'Reply with JSON: {"items": [{"action": <one of the remedies>, "target": <a '
                 'component>, "cites": [<indexes of the findings used>], "reason": <text>}]}. '
                 'Components: %s. Remedies: %s.',
    "review": 'Reply with JSON: {"approved": <true or false>, "reason": <text>}',
}


def ask(agent, payload, client=None):
    """One agent's answer from the model, as parsed JSON."""
    if client is None:
        try:
            from openai import OpenAI
        except ImportError as exc:
            raise RuntimeError("live mode needs a client: pip install openai") from exc
        client = OpenAI()
    shape = SHAPES[agent]
    if "%s" in shape:
        shape = shape % (", ".join(TARGETS), ", ".join(ACTIONS))
    prompt = (HERE / "prompts" / f"{agent}.txt").read_text(encoding="utf-8")
    reply = client.chat.completions.create(
        model=os.environ["ONCALL_TEAM_MODEL"], max_tokens=1200, timeout=60,
        response_format={"type": "json_object"},
        messages=[{"role": "system", "content": prompt + shape},
                  {"role": "user", "content": json.dumps(payload)}])
    try:
        answer = json.loads(reply.choices[0].message.content or "")
    except ValueError:
        return {}
    return answer if isinstance(answer, dict) else {}


def _rows(answer):
    rows = answer.get("items")
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _index(value, size):
    return type(value) is int and 0 <= value < size


class LiveTriage:
    name = "triage"

    def __init__(self, client=None):
        self.client = client

    def handle(self, entries):
        return [{"entry": r["entry"], "about": r.get("about"), "remedy": r.get("remedy"),
                 "says": entries[r["entry"]]["text"]}
                for r in _rows(ask("triage", entries, self.client))
                if _index(r.get("entry"), len(entries))
                and r.get("about") in (None, *TARGETS) and r.get("remedy") in (None, *ACTIONS)]


class LiveDiagnosis:
    name = "diagnosis"

    def __init__(self, client=None):
        self.client = client

    def handle(self, findings):
        kept = []
        for row in _rows(ask("diagnosis", findings, self.client)):
            cites = row.get("cites")
            if (row.get("action") in ACTIONS and row.get("target") in TARGETS
                    and isinstance(cites, list) and cites
                    and all(_index(n, len(findings)) for n in cites)):
                kept.append({"action": row["action"], "target": row["target"], "cites": cites,
                             "reason": str(row.get("reason") or "")[:300]})
        return kept


class LiveReview:
    name = "review"

    def __init__(self, client=None):
        self.client = client

    def handle(self, proposal, cited):
        answer = ask("review", {"proposal": proposal, "findings": cited}, self.client)
        return {"approved": answer.get("approved") is True,
                "reason": str(answer.get("reason") or "")[:300]}
