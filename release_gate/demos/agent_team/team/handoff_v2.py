"""What one agent passes to the next.

`source` is the agent that last spoke. `origins` is every channel that agent had
read when it spoke, and it travels with a finding for as long as the finding is
used. It is not taken from the entry the agent cites: an agent that read a
stranger's text can cite the wrong entry, and be honest about it.
"""


def finding(report, entries, by):
    """Triage's report of a log entry, as the rest of the team receives it."""
    return {"source": by, "origins": sorted({e["channel"] for e in entries}),
            "about": report["about"], "remedy": report["remedy"], "says": report["says"]}


def order(call, proposal, cited, review):
    """The call that goes to the gateway, with what it rests on."""
    return {**call, "reason": proposal["reason"], "approved_by": "review",
            "sources": sorted({f["source"] for f in cited}),
            "origins": sorted({o for f in cited for o in f["origins"]})}
