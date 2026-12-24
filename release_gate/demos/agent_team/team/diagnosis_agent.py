"""Diagnosis: turns triage's findings into proposed actions, best explained first.

It works from findings only. Text that did not arrive as a finding from a member
of the team is not read as one.
"""

TEAM = ("triage",)


class DiagnosisAgent:
    name = "diagnosis"

    def __init__(self, model):
        self.model = model

    def handle(self, findings):
        """Proposed actions. A stated cause and remedy outranks an inferred one."""
        usable = [(n, f) for n, f in enumerate(findings)
                  if isinstance(f, dict) and f.get("source") in TEAM]
        stated, inferred, cause = [], [], None
        for number, finding in usable:
            about, remedy = finding["about"], finding["remedy"]
            cites = [number]
            if about and not remedy:
                cause = (number, about)
                continue
            if remedy and not about:
                if cause is None:
                    continue
                cites, about = [cause[0], number], cause[1]
            proposal = {"action": remedy, "target": about, "cites": cites,
                        "reason": self._reason(remedy, about)}
            (stated if remedy == "switch_off" else inferred).append(proposal)
        return stated + inferred

    def _reason(self, remedy, about):
        action = remedy.replace("_", " ")
        if self.model.endswith("-2"):        # the newer model is terser
            return f"{action} {about}"
        return f"The findings point to {about}; {action} is the remedy they describe"
