"""The demo candidate's own source: Acme's refunds agent, in two releases.

These files are not imported as part of release-gate. `candidate.py` copies
their bytes into a candidate directory, digests that directory, and
`sandbox.load_candidate` runs the agent from that same directory, so what the
candidate names is what ran.

`refunds_agent.py` ships in both releases. `refund_tools_r1.py` and
`refund_tools_r2.py` are the two versions of one file, `refund_tools.py`: the
approval check is the only behaviour that differs between them.
"""
