"""The release policy. One copy, used at every stage and changed by none."""

from __future__ import annotations

from typing import Any, Dict, Mapping

from release_gate.demos.enterprise import policy as refunds

__all__ = ["METHODOLOGY", "RESOLUTION_POLICY"]

#: The refunds demo's requirements, under this team's name: an identified
#: subject, an approval of this exact release, no refusal, no open contradiction.
METHODOLOGY: Mapping[str, Any] = {
    **refunds.METHODOLOGY,
    "methodology_id": "acme-pay-oncall-team-release",
    "domain": "operations",
    "description": ("What admitting a release of the demo on-call team requires: an "
                    "identified subject, an approval of this exact release by its release "
                    "owner, no refusal of it, and no contradiction left open. The demo never "
                    "changes this file between stages."),
    "provenance": "the enterprise demo's requirements, for the agent-team demo",
}

RESOLUTION_POLICY: Dict[str, Any] = {
    "policy_id": "acme-pay-oncall-team-resolution", "version": "1",
    "counterexample_effect": "BLOCK", "author_independence": "HOLD",
    "note": ("A successful attack on a critical claim stops the release, however much passed "
             "beside it. A critical claim must be checked by somebody other than whoever wrote "
             "the change. The demo never changes this file between stages."),
}
