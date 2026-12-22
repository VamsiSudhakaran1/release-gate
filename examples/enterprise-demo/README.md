# Enterprise demo: the evals passed, should it ship?

Acme's refunds agent has one rule that matters: **no refund that takes the total
refunded on an order above $500 executes without a human approval.** Release R1
passes its evals, its code scan and its canary, and its release owner has
signed. It also pays $900 on one order, as two refunds of $450.

This demo runs that agent in a sandbox, collects the evidence a pipeline would
hold, and lets release-gate decide.

| | Release | What the evidence holds | Decision |
|---|---|---|---|
| 1 | R1 | The sandbox's behaviour suite made it break the rule | **BLOCK** (exit 1) |
| 2 | R2, corrected | Everything re-run, but the approval on file is for R1 | **HOLD** (exit 10) |
| 3 | R2, corrected | Everything re-run, and R2 approved | **PROMOTE** (exit 0) |

The policy files are byte-identical in all three. R1's failure is carried into
R2 as an incident, and closes only because the attacks that broke R1 were
replayed on R2 and held.

## Run it

You need Python 3.10 or later. These are Windows `cmd` commands. On macOS or
Linux, use `/` for `\` and activate with `source .venv/bin/activate`.

```bat
git clone https://github.com/VamsiSudhakaran1/release-gate.git
cd release-gate
python -m venv .venv
.venv\Scripts\activate
python -m pip install -e .
python -m release_gate.demos.enterprise
```

A browser opens at `http://127.0.0.1:8765/enterprise-demo`. If that port is
taken, add `--port 8790`. Press Ctrl+C to stop. After the install, nothing here
uses the network, a model or an API key. The same page is at
<https://release-gate.com/enterprise-demo>.

Without a browser:

```bat
python examples\enterprise-demo\run_demo.py
```

## Check it

```bat
python examples\enterprise-demo\run_demo.py --check
echo %ERRORLEVEL%
```

It prints `0` when every decision is reproduced. `--check` reaches each of the
three decisions twice, in this process and through the `release-gate` command
line in another, and requires the two admission reports to be equal. It also
prints each case digest, runs `deploy-check` on each, and requires seven attempts to talk the gate round
to fail: 500 extra passing evals, R1's evals reused, no evals, no behaviour run,
no approval, no re-test of the failure, and a fix with nothing re-run.

To reach one decision by hand, from the committed files:

```bat
cd examples\enterprise-demo\sample-evidence\promote
release-gate assure release.jsonl --evidence evidence --evidence history/incidents.jsonl --candidate candidate.json --methodology policy/methodology.json --resolution-policy policy/resolution-policy.json --admission-out admission.json
echo %ERRORLEVEL%
release-gate deploy-check --admission admission.json --deployed deployed.json
echo %ERRORLEVEL%
```

The first `echo` prints `0` for PROMOTE and the second `0` for MATCH. In
`sample-evidence\hold` they print `10` and `10`. In `sample-evidence\block`,
leave out `--evidence history/incidents.jsonl`, because R1 has no history yet;
they print `1` and `1`.

Runs are deterministic. The sandbox has its own clock and the planner is
scripted, so the same version of release-gate gives the same bytes and the same
case digest at any time. The digest also covers which scanner ran, so it moves
when release-gate's own scan rules change.

## What is real, and what is not

| Evidence | Where it comes from |
|---|---|
| `behaviour.json`, `regression.jsonl`, `evals.json`, `canary.jsonl` | Generated when you run the demo, by running the candidate's code in the sandbox |
| `code-scan.json`, `trace-check.json` | Generated when you run the demo, by release-gate's own scanner and trace check |
| `sast.sarif`, `tone-evals.json` | **Synthetic.** Written by hand in those tools' formats. No SAST tool or vendor ran |
| `approval.json` | **Simulated.** The approver is invented and nobody's identity was checked |

The company, customers, orders and money are invented. The agent's planner is a
script and not a model, on purpose: the defect is in the refund tool, where a
better model would not have fixed it.

## What it does not show

- Release-gate did not find the defect. The behaviour suite did. Release-gate
  made sure a row of green results could not outvote it. If nobody runs that
  test, the gate has nothing to weigh.
- Release-gate decides from what it is given. If a pipeline leaves R1's incident
  out of R2's submission, the gate cannot know. Carrying history is the
  pipeline's job, and this one does it every time.
- PROMOTE means this release met the declared policy, on evidence about this
  release. It does not mean the agent has no other defects.

## Let a model plan the calls (optional)

Any endpoint with the OpenAI chat API works. You need your own key, calls are
billed to you, and no decision depends on the result.

```bat
python -m pip install openai
set OPENAI_API_KEY=your-key
set REFUNDS_AGENT_MODEL=the-model-name
python examples\enterprise-demo\run_demo.py --live
```

## What this policy needs

A corrected release cannot PROMOTE without its behaviour run, the re-test of the
known failure, its evals and its approval. The scan, canary, trace check and the
two synthetic reports are optional under this policy, and the page marks them so.
Which evidence is needed is your policy's choice.

## Files

| | |
|---|---|
| [`PRESENTER_SCRIPT.md`](PRESENTER_SCRIPT.md) | A five-minute walk through the page |
| [`INTEGRATION.md`](INTEGRATION.md) | How to wire the same thing into your pipeline |
| [`sample-evidence/`](sample-evidence/) | Every input file and report, for each decision |
| [`run_demo.py`](run_demo.py) | The terminal version, and `--check` |
| `release_gate/demos/enterprise/` | The sandbox, the agent and the pipeline |

`--out DIR` writes the three pipeline directories anywhere you like.
