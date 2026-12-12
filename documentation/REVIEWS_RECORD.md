# The Reviews record and its check

Every pull request records its fresh-session reviews in a `## Reviews` section of its description (AGENTS.md §3). CI checks that record against GitHub itself, so a round cannot cite a commit, test, CI run, line or issue that does not exist, and an edit to the record leaves a trace.

- **Script:** `scripts/verify-reviews.mjs`
- **Workflow:** `.github/workflows/verify-reviews.yml`, job `verify-reviews`
- **Tests:** `tests/21-reviews-record.test.mjs`

## Format

The section starts at the line `## Reviews` and ends at the next level-two heading or the end of the description. It holds one `### Round N` heading per round, numbered from 1, and ends with one `Open issues:` line. Prose between the tables is allowed and is not checked.

```markdown
## Reviews

### Round 1
| Field | Value |
|---|---|
| Reviewer | cse_01AbCdEfGh |
| Date | 2026-12-12 |
| Commits | `e4f7efd..1a2b3c4` |
| CI | run 48220325938 on `1a2b3c4` |

| # | Severity | Finding | Where | Status | Fix | Test |
|---|---|---|---|---|---|---|
| 1 | must-fix | One line on what goes wrong | `scripts/verify-reviews.mjs:42` | fixed | `5d6e7f8` | `tests/21-reviews-record.test.mjs :: name of the test` |
| 2 | minor | One line | - | filed #151 | - | - |

### Round 2
| Field | Value |
|---|---|
| Reviewer | cse_01HiJkLmNo |
| Date | 2026-12-12 |
| Commits | `1a2b3c4..5d6e7f8` |
| CI | run 48220892143 on `5d6e7f8` |

No findings.

Open issues: #151
```

**Fields** (all four required in every round):

| Field | Value |
| :--- | :--- |
| Reviewer | The reviewing session's id, `cse_…` or `session_…`. |
| Date | `YYYY-MM-DD`. |
| Commits | `from..to`, as git reads a range: the commits after `from` up to and including `to`. `to` is a commit of the pull request. `from` is a commit of the pull request, or a commit the head descends from (the base the first round starts at). SHAs are 7 to 40 hex digits. |
| CI | `run <id> on <sha>`: an Actions run on the round's last commit (`to`). |

**Findings**: one table per round with the columns `# | Severity | Finding | Where | Status | Fix | Test`, rows numbered from 1. A round with no findings says `No findings.` instead.

| Column | Value |
| :--- | :--- |
| Severity | `must-fix`, `should-fix` or `minor`. |
| Where | `path:line`, `path:from-to`, or `-` when the finding has no place in a file. |
| Status | `fixed`, `filed #N` or `open`. |
| Fix | For `fixed`, the commit that fixed it; otherwise `-`. |
| Test | For `fixed`, the test that fails without the fix: `path`, or `path :: test name`; otherwise `-`. |

A cell may be wrapped in backticks. A `|` inside a cell is written `\|`.

## What the check fails on

The check fails closed: anything it cannot read is a problem, not a skip.

1. The description has no `## Reviews` section, or more than one; a round, table, field or row does not follow the format; a round is missing a field; `Open issues:` is missing.
2. A cited SHA is not a commit of the pull request: a range's `to`, a CI run's SHA, a fix commit. A range's `from` may also be a commit the head descends from.
3. A range is not a range (`from` does not come before `to`), or the rounds' ranges together leave a commit of the pull request uncovered.
4. A CI run does not exist, did not run on its stated SHA, did not succeed, or is not on the round's last commit.
5. The head's latest CI is not green: for each check run name on the head (this check left out), the newest run must have finished as success, neutral or skipped. The check waits up to 60 minutes for the head's CI to finish, and only when the record holds otherwise.
6. A `Where` file does not exist at the round's last commit, or has fewer lines than cited.
7. A fixed finding's test file does not exist at the head, or does not define the named test (a Rust `fn name(` in a `.rs` file, the quoted name in a script, the text itself elsewhere). Files are read through the contents API at that SHA, never code search.
8. A cited issue (`filed #N`, `Open issues:`) does not exist or is a pull request.
9. A `must-fix` or `should-fix` finding is `open`.

Notes (shown, not failing): a `minor` finding still open; a `must-fix` or `should-fix` finding filed as an issue, which only the maintainer may decide (AGENTS.md §3).

## What it cannot check

It checks that what the record cites exists and agrees with GitHub. It does not check that a review happened, that the reviewer was a fresh session (a session id is only checked for its form), that a test fails without its fix, that a finding's text is true, or that an issue's title matches its finding. Prose outside the tables is not read.

## Snapshot

Every run records the section in the job summary of its first step, before any wait: its SHA-256 (over the UTF-8 bytes as the description holds them) and the text. The second step repeats the hash next to the verdict. Editing the description starts a new run, so each version of the record that CI saw stays in the run history, and a hash that differs from the last run's shows the record changed.

## Why it runs this way

- `pull_request_target` runs the workflow file and script from the base branch, so a pull request cannot loosen the check it is judged by. The job checks out the base commit only and reads the pull request through the REST API; it never checks out, builds or runs pull request code.
- The token is read-only (`contents`, `pull-requests`, `issues`, `actions`, `checks`: read). The snapshot goes to the job summary, which needs no write scope.
- The description and every file the script reads are untrusted. They are parsed with plain string handling, never evaluated, and never put on a command line; the run log switches workflow commands off while untrusted text prints.
- It is not a required status check. Making it one is a repository setting for the maintainer.
