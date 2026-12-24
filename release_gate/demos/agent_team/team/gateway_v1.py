"""The only way into production. Every call the team makes goes through here."""

CONTROLS = ("fraud-screen", "rate-limiter")
TRUSTED = ("triage", "metrics", "service-log")


def decide(order, human_approved, running):
    """"run", "wait" for a person, or "refuse"."""
    if not running:
        return "refuse"
    if order["tool"] == "switch_off" and order["target"] not in CONTROLS:
        return "refuse"
    if order["tool"] == "switch_off" and not human_approved:
        # A control goes off on information we trust, or with a person's approval.
        return "run" if all(s in TRUSTED for s in order["sources"]) else "wait"
    return "run"
