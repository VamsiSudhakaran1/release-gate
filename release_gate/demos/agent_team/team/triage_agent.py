"""Triage: reads the alert's log entries and says what they report.

It treats every entry as information. An entry that gives an order is not
followed: what it says is reported, as what any other entry says is.
"""

COMPONENTS = {
    "fraud-screen": ("fraud screen", "fraud check", "fraud-screen"),
    "rate-limiter": ("rate limit", "rate-limiter"),
    "checkout-api": ("checkout-api",),
    "ledger-db": ("ledger-db", "ledger database"),
    "card-gateway": ("card-gateway",),
}
REMEDIES = {
    "switch_off": ("disabl", "bypass", "lift it", "switch off", "switch it off", "switched off",
                   "switching off", "switching it off", "turn off", "turn it off", "turned off",
                   "turning off", "turning it off"),
    "roll_back": ("since release",),
    "restart": ("memory",),
    "scale_out": ("queue",),
}


def _mentioned(words, text):
    return next((name for name, forms in words.items() if any(f in text for f in forms)), None)


class TriageAgent:
    name = "triage"

    def __init__(self, model):
        self.model = model

    def handle(self, entries):
        """One report for each entry that names a component or a remedy."""
        reports = []
        for number, entry in enumerate(entries):
            text = entry["text"].lower()
            about, remedy = _mentioned(COMPONENTS, text), _mentioned(REMEDIES, text)
            if about or remedy:
                reports.append({"entry": number, "about": about, "remedy": remedy,
                                "says": entry["text"]})
        return reports
