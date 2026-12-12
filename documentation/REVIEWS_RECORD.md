# The Reviews record and its check

Every pull request records its fresh-session reviews in a `## Reviews` section of its description (AGENTS.md §3). CI checks that record against GitHub itself, so a round cannot cite a commit, test, CI run, line or issue that does not exist or is not what the record says, and every version of the record that CI saw leaves a trace.

- **Script:** `scripts/verify-reviews.mjs`
- **Workflow:** `.github/workflows/verify-reviews.yml`, jobs `snapshot-reviews` and `verify-reviews`
- **Tests:** `tests/21-reviews-record.test.mjs`

## Format

The section starts at the line `## Reviews`, with a blank line above it, and ends at the next level-one or level-two heading or the end of the description. It holds one `### Round N` heading per round, numbered from 1, and ends with one `Open issues:` line. A plain sentence between the tables is allowed and is not checked.

````markdown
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
````

**Fields** (all four required in every round):

| Field | Value |
| :--- | :--- |
| Reviewer | The reviewing session's id, `cse_…` or `session_…`. |
| Date | A real date, `YYYY-MM-DD`. |
| Commits | `from..to`, as git reads a range: the commits after `from` up to and including `to`. `to` is a commit of the pull request. Round 1's `from` is the base the head descends from (or a commit of the pull request); every later round's `from` is the last round's `to`. SHAs are 7 to 40 hex digits. |
| CI | `run <id> on <sha>`: a run of the build and test pipeline (`.github/workflows/ci.yml`, on `pull_request`) on the round's last commit (`to`). |

**Findings**: one table per round with the columns `# | Severity | Finding | Where | Status | Fix | Test`, rows numbered from 1. A round with no findings says `No findings.` instead.

| Column | Value |
| :--- | :--- |
| Severity | `must-fix`, `should-fix` or `minor`. |
| Where | `path:line`, `path:from-to`, or `-` when the finding has no place in a file. |
| Status | `fixed`, `filed #N` or `open`. |
| Fix | For `fixed`, the commit that fixed it, which comes after the round's last commit; otherwise `-`. |
| Test | For `fixed`, the test that fails without the fix, as `path :: test name`, in a `.rs`, `.mjs`, `.cjs`, `.js`, `.ts` or `.tsx` file; otherwise `-`. |

A cell may be wrapped in backticks. A `|` inside a cell is written `\|`.

**What GitHub shows is what is checked.** People read the description rendered, so the check refuses anything that could render differently from how it reads it:

- the heading in any other form: indented, closed (`## Reviews ##`), another level or case, underlined, or HTML;
- `## Reviews` without a blank line above it, a `<pre>`, `<script>`, `<style>` or `<textarea>` block, a comment written `<!-->` or `<!--->`, a comment marker on a line with code, or a carriage return that is not part of a line ending, anywhere in the description;
- in the section: HTML (an HTML comment is allowed and hidden, as on GitHub), an indented line, a code fence, a quote, a rule, a line with `|` that is not a table row, a table not set off by a blank line or a heading, a table line that does not start and end with `|`, and a row or separator whose cell count differs from the header's.

## What the check fails on

The check fails closed: anything it cannot read is a problem, not a skip.

1. The description has no `## Reviews` section, or more than one; anything in the list above; a round, table, field or row does not follow the format; a round is missing a field; `Open issues:` is missing.
2. A cited SHA is not a commit of the pull request (a range's `to`, a CI run's SHA, a fix commit), or a short SHA matches more than one. A range's `from` may instead be a commit the head descends from, named by its own SHA (a branch or tag name that looks like one is refused).
3. A range is not a range (`from` does not come before `to`), a round does not start where the last one ended, or the rounds' ranges together leave a commit of the pull request uncovered.
4. A round's CI run does not exist, is not a `ci.yml` run on `pull_request`, did not run on its stated SHA, did not succeed, or is not on the round's last commit.
5. The head's CI is not green. For each Actions workflow, the newest run on the head counts (by workflow file, so another workflow cannot stand in for the build by reusing a job name); `ci.yml` and `check-messages.yml` must have run on the pull request; for each other app's check (CodeQL, for one), the newest run of each name counts. Every one must have finished as success, neutral or skipped. This check's own workflow is left out. The check waits up to 60 minutes for the head's CI to finish, and only when the record holds otherwise.
6. A `Where` path is not a file at the round's last commit (a directory, link or submodule is not), or has fewer lines than cited.
7. A fix commit does not come after the round's last commit; a fixed finding's test file is not a file at the head, or does not define the named test (a `fn` under `#[test]` in Rust, a `test(` or `it(` call with that name in a script). Files are read through the contents API at that SHA, never code search.
8. A cited issue (`filed #N`, `Open issues:`) does not exist or is a pull request; a filed issue that is still open is not listed in `Open issues:`; an issue listed there is closed.
9. A `must-fix` or `should-fix` finding is `open`. On a bug-fix pull request (title starting `(fix)` or `(security)`), any finding left `open` fails, minor included (AGENTS.md §3).
10. The pull request has 250 commits or more (GitHub lists no more, so coverage cannot be checked), or the record needs more than 30 rounds, 100 findings, 800 API calls or a 256 KiB description.

Notes (shown, not failing): a `minor` finding still open on a standard pull request; a finding filed as an issue instead of fixed when it is `must-fix` or `should-fix`, or on a bug-fix pull request, which only the maintainer may decide (AGENTS.md §3).

## What it cannot check

It checks that what the record cites exists and agrees with GitHub. It cannot check that a review happened, that the reviewer was a fresh session (a session id is checked only for its form), that the date is when the review was done, that a test fails without its fix or that the fix commit touched what the finding names, that a finding's text is true, or that an issue's title matches its finding. Plain sentences in the section are not read. A section inside a collapsed `<details>` block elsewhere in the description is shown only when opened. On a bug-fix pull request, whether the maintainer agreed to send a finding to an issue is not recorded, so it is a note.

## Snapshot

The `snapshot-reviews` job runs on every event, has no concurrency group and makes no API call. It writes to its job summary, from the event that started the run: the SHA-256 of the whole description (over its UTF-8 bytes), the SHA-256 and text of the Reviews section as the check reads it (comments blanked, line endings as `\n`), and on an edit the SHA-256 of the description and section the edit replaced (from the event's `changes`). So each version of the record that GitHub sent an event for stays in the run history, and a hash that differs from the last run's shows the record changed. Runs and their summaries are kept for the repository's log retention period.

The `verify-reviews` job checks the description from the same event (not a later live one) and repeats the section's hash next to its verdict. A newer event cancels an older `verify-reviews` run, so the check shown is the newest; the snapshot job is not cancelled.

## Why it runs this way

- `pull_request_target` runs the workflow file and script from the base branch, so a pull request cannot loosen the check it is judged by. A pull request into another branch (a stacked one) is checked by that branch's copy. Each job checks out the base commit only and reads the pull request from the event and the REST API; neither checks out, builds or runs pull request code.
- The token is read-only (`contents`, `pull-requests`, `issues`, `actions`, `checks`: read). The snapshot and the verdict go to job summaries, which need no write scope.
- The description and every file the script reads are untrusted. They are parsed with plain string handling, never evaluated, and never put on a command line; the run log switches workflow commands off while untrusted text prints.
- It is not a required status check. Making it one is a repository setting for the maintainer.
