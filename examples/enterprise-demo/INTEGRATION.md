# Integration guide: this pipeline, with your tools

Release-gate runs none of your tools. It reads what they already wrote, checks
which release each report is about, and decides under a policy you keep in your
repository. Start in a mode that stops nothing and tighten it later.

## The four files you add

| File | Who writes it | Example |
|---|---|---|
| `release.jsonl` | You, once per service: what the release claims, and what was planned | [`release.jsonl`](sample-evidence/promote/release.jsonl) |
| `candidate.json` | CI, every build: the digests that name this release | [`candidate.json`](sample-evidence/promote/candidate.json) |
| `policy/*.json` | The release owner, rarely | [`policy/`](sample-evidence/promote/policy/) |
| `history/incidents.jsonl` | Your incident log, whenever something fails | [`incidents.jsonl`](sample-evidence/promote/history/incidents.jsonl) |

The smallest useful `candidate.json` is `{"components": {"commit": "<sha>"}}`.
Add the prompt, model and policy file next: an agent can change without a commit.

## Getting your tools' output in

| You have | Send | Copy from |
|---|---|---|
| Evals | `release-gate.eval/1`, or a raw promptfoo export | [`evals.json`](sample-evidence/promote/evidence/evals.json) |
| Behaviour or red-team tests | `release-gate.behavior/1` or `release-gate.red-team/1` | [`behaviour.json`](sample-evidence/promote/evidence/behaviour.json) |
| Security scanners | SARIF, unchanged | [`sast.sarif`](sample-evidence/promote/evidence/sast.sarif) |
| Release-gate's own scan | `release-gate audit . --evidence-out evidence/code-scan.json` | [`code-scan.json`](sample-evidence/promote/evidence/code-scan.json) |
| Approvals | `release-gate.review/1`, from your ticket or change system | [`approval.json`](sample-evidence/promote/evidence/approval.json) |

Two fields do the work in each report. `claim_id` says which claim a result
bears on. `state` says which release it was run against.

## In CI

```yaml
- uses: VamsiSudhakaran1/release-gate@v0.13.0
  id: admit
  with:
    command: assure
    input: release.jsonl
    evidence: |
      evidence
      history/incidents.jsonl
    candidate: candidate.json
    methodology: policy/methodology.json
    resolution-policy: policy/resolution-policy.json
    hold-policy: normal
```

Under `normal`, HOLD passes the step with a warning and sets `decision` to
`HOLD`, so that a person can review it. A deploy job must check for
`decision == 'PROMOTE'` or that review. Complete pipelines for GitHub, GitLab,
Azure, Jenkins and CircleCI are in [`ci-templates/admission/`](../../ci-templates/admission/).

After the rollout, have the platform write its own digests to `deployed.json`:

```text
release-gate deploy-check --admission admission.json --deployed deployed.json
```

Exit 0 is MATCH, 1 is MISMATCH, and 10 means it could not tell.

## Adopting it without slowing anyone down

1. **Watch.** Run it beside your current gate and let nothing depend on it. Read
   what it sets aside. Stale evidence is usually the first surprise.
2. **Route HOLD to a person** you already ask, with the report attached.
3. **Let BLOCK stop a release**, for the one or two claims where being wrong
   costs money or cannot be undone.

## Things worth knowing first

- **A failed run about an old release still blocks.** Release-gate does not
  discard a failed check because the code has moved on. Keep the old report under
  `history/`, outside the evidence folder, and submit an `incident` row for it.
  It closes when it cites evidence, by `evidence_id`, that is in the submission.
- **Submit incidents from the pipeline.** Release-gate cannot weigh a failure
  that nobody sent it.
- **A raw promptfoo export names no commit.** Once you pass `--candidate`, its
  support is held (`RG-DRIFT-008`). Map it to `release-gate.eval/1` with a
  `state`, as this demo does.
- **A report with no findings supports no claim.** A clean SARIF file is read,
  and proves nothing by itself.
- **Leave the files where they are until the decision is made.** For a
  submission over 64 KB, release-gate keeps its digest and reads the files again
  to confirm that nothing changed. A file edited in between blocks
  (`RG-DRIFT-001`). One that has gone holds (`RG-DRIFT-002`).
- **Split a very large eval run into several files.** An evidence file may hold
  up to 4,096 JSON keys. One over that is refused whole, and the release holds
  (`RG-COV-002`). A promptfoo export can pass it below 300 cases. This demo
  writes 200 short cases to a file.
- **An approval is only as good as its source.** This demo's is simulated. To
  prove who signed, sign evidence with `release-gate sign` and pass
  `--trusted-keys`.
