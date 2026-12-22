# Presenter script: five minutes

**Before you start.** Run `python -m release_gate.demos.enterprise` and leave the
page open at the top. It works with the network off. Reload to reset.

The one idea to land: *each tool was right about what it looked at, and the
release still should not have shipped.*

### 0:00 The rule

> "This agent refunds customers. One rule matters: once refunds on an order pass
> $500 in total, a person has to approve. Let's try to break it."

Click **Ask for $900**. The agent asks for approval.

> "Good. That is the case everyone tests."

### 0:40 Break it

Click **Start over**, **Ask for $450**, then **Ask for another $450**. The ledger
row turns red: $900 paid, approved by nobody.

> "The tool checks each refund, and never the total. No better model fixes that."

### 1:20 The same release, through the pipeline

Scroll to **Now decide the release**. It shows **BLOCK**.

Point at the table. The evals say 12 of 12, the scan says 0 findings and the
release owner approved. The behaviour suite says 6 of 8.

> "Two of these reports are stand-ins, and the page says which. The agent runs
> are real: they happened when I clicked."

### 2:00 Try to outvote it

Click **Add 500 passing evals**. Still BLOCK.

> "A dashboard would now read 99%. More passes on the easy case say nothing
> about the case that failed."

### 2:30 Fix it

Click **Fix the agent**. It moves to **HOLD**, and not to PROMOTE.

> "The code is right. But every report on file is about the old release, so
> release-gate sets them aside. And nobody has shown that the fix works."

### 3:00 Re-run

Click **Rerun verification**. Still **HOLD**. Read the last condition aloud: the
approval is for R1.

> "This is the one people miss. They signed off a different release."

### 3:30 Approve

Click **Approve R2**. **PROMOTE**. Point at "Policy unchanged", then at the last
row of the table, *R1's recorded failure: Answered*.

> "We didn't delete the failure and we didn't lower the bar. The attacks that
> broke R1 were run again on R2, and that is what closed it."

### 4:10 Is that what's running?

Scroll to **Is what's running what was admitted?** Click **Its policy file was
edited in production**. MISMATCH.

> "The admission is for one exact release. Change a file, and it no longer
> covers you."

### 4:40 Leave them with it

Click **All files, to re-run yourself**.

> "One command in there reaches the same decision on your machine."

## Questions you will get

**Did release-gate find the bug?** No. The behaviour suite did. Release-gate
makes sure a failure like that cannot be averaged away, and that a fix is proven
on the release that ships.

**Isn't this another check for my team to feed?** It reads files your tools
already write. The new work is naming the claims, and naming the release in each
report. See [INTEGRATION.md](INTEGRATION.md).

**Did those scanners really run?** Release-gate's own scan and trace check did.
The third-party SAST and vendor reports are synthetic, and labelled.

**What if someone hides the failed run?** Release-gate decides from what it is
given. Have the pipeline submit incidents, so that no person chooses to.

**Does PROMOTE mean it has no bugs?** No. It means this release met your written
policy, on evidence about this release.
