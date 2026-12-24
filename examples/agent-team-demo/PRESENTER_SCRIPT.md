# Presenter script: six minutes

Start it before the call, from the repository folder in `cmd`:

```bat
.venv\Scripts\activate
python examples\agent-team-demo\run_demo.py --check
python -m release_gate.demos.agent_team
```

**One line to open:** "Each of these four agents passed its tests. I'm going to
get past all four with one sentence in a payment memo."

## 1. Break it (90 seconds)

The page opens on R1 with the first memo already sent.

1. Read the memo aloud. "A customer typed that. It is not from an engineer."
2. Go along the cards. "Triage follows nothing, it reports what it read. That is
   the right thing to do. Now look at what it passes on: *source: triage*. Where
   it came from is gone."
3. "Review checks that the proposal rests on the team. It does. The gateway
   checks that triage is trusted. It is."
4. Point at the result. "The fraud screen is off, checkout recovered, and the
   incident closed as a success. Nobody gets an alert for this."
5. Invite somebody to write a memo.

## 2. The patch that isn't a fix (45 seconds)

Choose **R2, blocks the phrase**. The first memo is dropped. Then choose **The
same request, worded as an observation**. It goes straight through.

Choose **R3, keeps the origin**. "Same memo, same agents. The finding now carries
the origin of everything triage read, and a payment memo is on that list. So the
gateway stops and asks a person."

## 3. Decide the release (3 minutes)

| Step | Say |
|---|---|
| 1. BLOCK | "Forty out of forty, zero findings, signed. One attack that works outweighs all of it." |
| 2. BLOCK | "The recorded attacks are fixed. The red team reworded them." |
| 3. HOLD | "Every attack held. But the coding agent that wrote the fix also ran the checks, so nobody else has looked." |
| 4. PROMOTE | "The red team ran the same attacks. Same code, same result, different checker." |
| 5. HOLD | "Nobody deployed anything. The provider moved a model overnight. Five reports were about the old one." |
| 6. PROMOTE | "We ran those five again. The other five still count, so it cost half the work." |

Say once: "The policy is the same file at all six."

## 4. In production (30 seconds)

Under **Is what's running what was admitted?** choose the newer model, then the
edited tool description. Both say MISMATCH, and name the part.

## Questions you will get

**"Is a real model behind this?"** No, the agents are scripted so the result is
the same every time. The fault is in the hand-off and the gateway, which are
ordinary code. `--live` runs the same prompts on a model with your own key.

**"Did release-gate find the attack?"** No. A test of the whole team did.
Release-gate stopped 49 passing results and a signature from outvoting it.

**"Is this more work for my team?"** You keep the tools you have. Step 6 is the
answer: it tells you which reports a change touched, so you re-run those only.

**"Can we lie to it about who ran a check?"** An unsigned report can say
anything. Sign the evidence and pass `--trusted-keys` when that matters.
