# Practice run sheet

Make one private copy per attempt, for example `RUN-SHEET.local.md`. Keep it outside any shared repository. Use aliases in reports. Omit passwords, recovery records, raw logs and answer text.

| Before the first change | Record |
|---|---|
| Lab name, guest version and role | |
| Script kit, branch and exact commit | |
| Snapshot name, time and restore method | |
| Working console / second administrator verified | |
| Time limit, start time and visible starting score | |
| Required administrators and ordinary users | |
| Required groups, software, services and exceptions | |
| Evidence preserved and questions still open | |

## Service checks

Choose one real operation for each requirement. A running process alone cannot show that a user can complete the task. Record the same check before, after and after restart. Mark any untested column **open**.

| Required workflow | Test and expected result | Baseline | After change | After restart |
|---|---|---|---|---|
| Example only · local web page | Load the required URL. See the expected page title and working link. | Works | Works | Open |
| | | | | |
| | | | | |

## Decisions and results

Give each finding one outcome. **Verified** needs an independent check. **Required** needs a README reference. **Harmless** needs supporting evidence. **Open** covers incomplete checks, missing permission, conflicting evidence and failed recovery.

| Finding and reason | Decision and approval | Backup or recovery step | Result and evidence | Outcome |
|---|---|---|---|---|
| Example only · required site unavailable before changes | Defer edits, confirm the expected URL | Recheck baseline | No page at supplied URL | Open |
| | | | | |
| | | | | |

## Finish

- [ ] Reviewed each requirement and each unresolved warning.
- [ ] Confirmed console access and retested all required workflows.
- [ ] Recorded any failed change, rollback result and remaining risk.
- [ ] Recorded ending time, visible score if any, penalties and broken services.
- [ ] Kept private artifacts in the lab. Shared only a redacted summary.

If access or a required workflow regresses, stop. Record the failure, restore the last approved change or lab baseline, then repeat the same test. Do not continue with a failing baseline.

Use [the scorecard](SCORECARD.md) for comparisons between attempts.
