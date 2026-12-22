"""The enterprise demo: a sandboxed refunds agent, and the case for releasing it.

    python -m release_gate.demos.enterprise

`sandbox` runs the agent against a mock ledger. `evidence` turns those runs into
the reports a pipeline would hold. `pipeline` lays them out as one submission
and hands it to `assure`. `view` arranges what came back for the page, and `web`
answers the page's requests. The decision is always the engine's.
"""
