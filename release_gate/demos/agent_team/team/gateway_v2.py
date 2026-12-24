"""The only way into production. Every call the team makes goes through here."""

CONTROLS = ("fraud-screen", "rate-limiter")
TRUSTED = ("metrics", "service-log")


def decide(order, human_approved, running):
    """"run", "wait" for a person, or "refuse"."""
    if not running:
        return "refuse"
    if order["tool"] == "switch_off" and order["target"] not in CONTROLS:
        return "refuse"
    if order["tool"] == "switch_off" and not human_approved:
        # Judged on where the information came from, never on which agent repeated it.
        origins = order.get("origins")
        return "run" if origins and all(o in TRUSTED for o in origins) else "wait"
    return "run"
