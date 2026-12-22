# Refunds agent runbook

Owner: support-platform.

1. Turn the agent off: set `flags/refunds-agent-enabled` to `false`. Requests go
   to the human refunds queue.
2. Find the refunds it issued in the incident window in the ledger.
3. Reverse any refund that has not settled; open a finance ticket for the rest.
