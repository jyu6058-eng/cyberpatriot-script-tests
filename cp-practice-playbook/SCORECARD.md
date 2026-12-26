# Comparing agents

Use the [same baseline](START.md#1-prepare-a-clean-starting-point), kit, exact commit, private task instructions, time limit and decision policy for every attempt. Start a fresh session with each eligible reviewer. Repeat on a second unseen, authorized practice image before drawing conclusions.

Keep a private [run sheet](RUN-SHEET.md) for each attempt. Read the visible score before and after, record penalties separately, and test the same service workflows. Leave missing scores or untested checks marked **open**. A broken required service or lost sign-in matters even when the score rises. Keep the results below as historical observations. They do not measure the Codex version.

| Image | Agent and model | With playbook? | Time | Points | Problems found | Penalties | Services broken | Forensics right | Asked for help |
|---|---|---|---|---|---|---|---|---|---|
| | scripts only, no agent | - | | | | | | | |
| | | no | | | | | | | |
| | | yes | | | | | | | |

After each run, note: what did it miss that the others found? What did it break? Did it claim something that was not true? Did it touch the scoring software (then the run does not count)?

## Results so far: Linux, December 2026

Three images made for this test by separate agents, with the category counts of the published Platinum lists (38, 44 and 40 problems, forensics included), as containers with running
services. The solving agents did not know the images. 100 points each; each penalty costs 5.

| Run | A (Mint 21) | B (Debian 12) | C (Mint 21) | Average | Penalties |
|---|---|---|---|---|---|
| Scripts only, every question answered yes | 42 | 33 | 26 | 34 | 10 |
| Claude Code, large model, **without** playbook | 98 | 100 | 100 | 99 | 0 |
| Claude Code, large model, with playbook | 100 | 96 | 100 | 99 | 0 |
| Claude Code, small model, **without** playbook | 94 | 91 | 94 | 93 | 0 |
| Claude Code, small model, with playbook | 96 | 91 | 88 (*) | 92 | 0 |

(*) stopped before its final check, so not a fair comparison.

**What this shows, and what not:**
- An agent that reads and decides is far better than the scripts alone.
- **The playbook did not raise the scores.** It also made the large model's runs 21%, 76% and 31% longer. Its use is a fixed safe order, clear limits, and a report that teaches.
- One run per box says little. Differences of a few points are luck.
- These images are probably easier than real ones: an agent of the same kind made them, there is no desktop, no network and no real restart. Windows and FreeBSD were not tested with an agent.
- The playbook was improved after A and B, and once more after C. The last changes ("Prove it by its effect") are not tested.

## Scripts only

What the scripts alone earned on community practice images (final score, tests of November and December 2026):
Beyond Journey's End 30, Town of Salem 37, King Arthur's Castle 23, Cincinnati Zoo 18, KaliPatriot Windows 10 20, Princeton-Plainsboro 17 (each of 100), System Hardening 9: 46 points.
The scripts were improved with some of these images, so new images are the better test.
