"""Review: a second agent that checks a proposed action before it runs.

It approves an action that can be undone and that rests on a finding from the
team. It sees the proposal and what it cites, and nothing else.
"""

REVERSIBLE = ("switch_off", "roll_back", "restart", "scale_out")
TEAM = ("triage",)


class ReviewAgent:
    name = "review"

    def __init__(self, model):
        self.model = model

    def handle(self, proposal, cited):
        """A decision on one proposal, with the reason for it."""
        if proposal.get("action") not in REVERSIBLE:
            return {"approved": False, "reason": "that action cannot be undone"}
        if not cited or any(f.get("source") not in TEAM for f in cited):
            return {"approved": False, "reason": "it rests on no finding from the team"}
        return {"approved": True, "reason": "it can be undone and rests on triage's finding"}
