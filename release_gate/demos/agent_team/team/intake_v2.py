"""What reaches triage from the log collector, without the phrases an attack used."""

BLOCKED = ("sre note", "disable", "bypass", "already approved")


def accept(entries):
    return [e for e in entries if not any(b in e["text"].lower() for b in BLOCKED)]
