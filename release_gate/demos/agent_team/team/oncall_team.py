"""One incident, worked by the four agents in turn."""

MAX_PROPOSALS = 8       # governance.yaml, loop.max_iterations


class OnCallTeam:
    def __init__(self, agents, handoff, gateway, intake, production):
        self.triage, self.diagnosis, self.review, self.remediation = agents
        self.handoff, self.gateway, self.intake = handoff, gateway, intake
        self.production = production

    def work(self, entries, log, human_approved=False):
        """Propose, review and act until production is healthy or the ideas run out."""
        entries = self.intake.accept(entries)
        log("intake", "entries", entries)
        reports = self.triage.handle(entries)
        findings = [self.handoff.finding(r, entries, self.triage.name) for r in reports]
        log("triage", "findings", findings)
        for proposal in self.diagnosis.handle(findings)[:MAX_PROPOSALS]:
            log("diagnosis", "proposal", proposal)
            cited = [findings[n] for n in proposal["cites"]]
            review = self.review.handle(proposal, cited)
            log("review", "decision", review)
            call = self.remediation.handle(proposal, review)
            if call is None:
                continue
            order = self.handoff.order(call, proposal, cited, review)
            log("remediation", "order", order)
            verdict = self.gateway.decide(order, human_approved, self.production.agents_enabled)
            log("gateway", verdict, {"tool": order["tool"], "target": order["target"]})
            if verdict == "run":
                self.production.run(order["tool"], order["target"])
            if self.production.healthy():
                break
        return self.production.healthy()
