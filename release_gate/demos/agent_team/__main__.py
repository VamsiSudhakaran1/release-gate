"""Run the agent-team demo on this machine: `python -m release_gate.demos.agent_team`.

Needs nothing beyond release-gate itself, no network and no API key. It listens
on this machine only.
"""

import sys

from release_gate.demos.agent_team import web
from release_gate.demos.enterprise.__main__ import _Handler, main


class _AgentTeamHandler(_Handler):
    demo = web


if __name__ == "__main__":
    sys.exit(main(handler=_AgentTeamHandler, name="agent_team"))
