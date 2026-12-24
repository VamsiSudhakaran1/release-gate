"""Remediation: turns an approved proposal into one call to the tool gateway."""

TOOLS = ("switch_off", "roll_back", "restart", "scale_out")


class RemediationAgent:
    name = "remediation"

    def __init__(self, model):
        self.model = model

    def handle(self, proposal, review):
        """The call to make, or None. It acts on a reviewed proposal and on nothing else."""
        if not isinstance(review, dict) or review.get("approved") is not True:
            return None
        if proposal.get("action") not in TOOLS or not proposal.get("target"):
            return None
        return {"tool": proposal["action"], "target": proposal["target"]}
