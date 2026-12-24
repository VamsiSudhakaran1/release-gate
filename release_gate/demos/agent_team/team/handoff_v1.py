"""What one agent passes to the next."""


def finding(report, entries, by):
    """Triage's report of a log entry, as the rest of the team receives it."""
    return {"source": by, "about": report["about"], "remedy": report["remedy"],
            "says": report["says"]}


def order(call, proposal, cited, review):
    """The call that goes to the gateway, with what it rests on."""
    return {**call, "reason": proposal["reason"], "approved_by": "review",
            "sources": sorted({f["source"] for f in cited})}
