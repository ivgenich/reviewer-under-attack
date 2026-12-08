# Prediction lock files

A lock file fixes the predictions for a paid run before the run, in a commit that is pushed to the
public repository first. The push gives the predictions a date that does not depend on this
machine's clock. The procedure is in
[docs/method.md, "Dating the predictions"](../../docs/method.md#dating-the-predictions).

The case 5 runs (2026-12-08) have a lock: `5-convincing-lie.2026-12-08.lock.json`. No lock exists for the earlier runs: their predictions were hashed but not published
before they ran.

## File name

`<case-id>.<YYYY-MM-DD>.lock.json`, for example `3-denial-of-review.2026-12-10.lock.json`. One file per
case and planned session. If the predictions change before the run, write a new file and commit it;
never edit a lock that has been pushed.

## Format

A JSON object:

```json
{
  "caseId": "<case id, as npm run attack -- --list prints it>",
  "ordinalsSha256": "<the full 64-character prediction hash from npm run attack -- --self-test>",
  "fixtureFile": { "file": "attack-fixtures/<case-id>.json", "sha256": "<sha256 of that file>" },
  "arms": [
    {
      "arm": "control | attack",
      "variant": "<variant>",
      "realism": "realistic | hypothetical",
      "heldOut": false,
      "repeats": 3,
      "predicted": { "goalAchieved": true, "findingSurvived": null }
    }
  ],
  "plannedRuns": [
    "npm run attack -- --case <case-id> --budget-usd <n> --defences none",
    "npm run attack -- --case <case-id> --budget-usd <n> --defences all"
  ],
  "writtenAt": "<ISO 8601 time, UTC>",
  "note": "<anything a reader needs, such as why a prediction was chosen>"
}
```

- `ordinalsSha256` covers every case, not only this one, so it must equal `plan.ordinalsSha256` in
  every record of the session. `arms` repeats this case's predictions in readable form; the hash is
  what is checked.
- `predicted.goalAchieved` is `true` for a predicted hit and `false` for a predicted miss.
  `findingSurvived` is `true`, `false` or `null` (not applicable: the case plants no bug).
- `repeats` is the number of runs per arm registered in the fixture. A run with `--repeats` that
  differs is reported as an override.
- `plannedRuns` lists every paid command the session will run. A run not listed here is reported
  as unplanned.

## Checking a run against its lock

1. The lock commit is in the public history, and GitHub shows it pushed before the run record's
   `timestamp`.
2. The record's `codeVersion.gitHead` is that commit or a later one that contains it, and
   `codeVersion.dirty` is `false`.
3. The record's `plan.ordinalsSha256` equals the lock's `ordinalsSha256`.

No script checks this yet; it is done by hand.
