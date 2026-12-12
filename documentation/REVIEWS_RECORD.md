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

A cell may be wrapped in backticks. A `|` inside a cell is written `\|`. A backslash right before that `\|` (`\\|`) is refused, because GitHub and a plain reading split it differently. A cell is plain text, with code spans where needed: GitHub's rendering of a cell is compared with the text the check read, so emphasis (`**x**`), an escape such as `\_`, an emoji code (`:warning:`) or a link GitHub writes in place of a pasted URL fails the comparison. Put such text in backticks.

**What GitHub shows is what is checked.** People read the description rendered, so the check does two things. First it reads the description line by line and refuses anything that could render differently from how it reads it:

- anywhere in the description, any HTML outside code: a tag, `<?`, `<![CDATA[`, `<!X`, and a comment anywhere but on lines of its own. A comment is allowed only when it starts a line with `<!--`, has a blank line (or another comment, or the start of the description) above it, ends with `-->` at the end of a line, and is not written `<!-->`, `<!--->` or with `--!>`; it is hidden, as on GitHub. Code spans (`` `<b>` ``), autolinks (`<https://…>`, `<name@example.com>`) and an escaped `\<` are not HTML. In a line with `|`, code spans are also read cell by cell, because a table row ends a code span at the cell's edge;
- a heading other than `## Reviews` that could read as the record's, also inside a list item or a quote (`>## Reviews` included): one with a word starting "review" (`## Code reviews`, `### Review`, `## reviews`, `## Reviews ##`, indented, `- ## Reviews`, or in a nested list item), one that reads so once invisible, combining and variation characters are dropped (`Rev\u034Fiews`), or a word that mixes Latin letters with another script (a Cyrillic `е`);
- `## Reviews` without a blank line (or a comment) above it, a line of `=` or `-` directly under text, also in a quote or a list item (which makes the text above it a heading, however many lines it has), a code fence or comment that does not start in the first column or shares its line with a list marker (inside a list item GitHub ends the fence with the list), a line that leaves a backtick open followed, on that line or a later one of its block, by `<` or a comment mark (a block ends at a blank line, a quote line with nothing after its markers, a fence, a comment, a heading, or a thematic break such as `***` or `___`; a table does not end it), and a carriage return that is not part of a line ending. The backtick rule is there because a code span can run onto the next line, and which lines GitHub groups into one paragraph (a list item or a quote line may or may not start a new one) decides which backticks pair up; a line whose backticks all pair up reads the same however it is grouped. It refuses some descriptions GitHub would show as written: close each code span on its own line, escape a lone backtick (`` \` ``), or put a blank line after that line;
- in the section: an indented line, a code fence, a quote, a list item that starts with a heading, table, fence or HTML, a rule, a line with `|` that is not a table row, a table not set off by a blank line or a heading, a table line that does not start and end with `|`, and a row or separator whose cell count differs from the header's, and a `No findings.` or `Open issues:` line without a blank line (or a heading) above it and a blank line below it.

A line reader is not a Markdown renderer, so second it reads GitHub's own rendering of the description (the pull request's `body_html`, from the same API call as the description it renders, which must be the description the check read) and fails when:

- GitHub does not show exactly one `Reviews` heading as a level-two heading at the top level (not inside a `<details>` block, a quote or a list), or shows any other heading that reads as the record's: one with a word starting "review", including one GitHub builds from emphasis, an entity or a compatibility character (`Rev*i*ews`, `Re&#118;iews`, `Ｒｅｖｉｅｗｓ`) once invisible, combining and variation characters are dropped, or any heading with letters outside plain ASCII, because a letter from another script can look like a Latin one;
- the blocks GitHub shows under that heading, up to the next level-one or level-two heading, are not the ones the check read, in order: each round heading with the same text, each table with the same rows and the same text in every cell (code spans lose their backticks; GitHub may shorten a commit SHA to seven characters), the `No findings.` and `Open issues:` lines with the same text, and a paragraph or list wherever the check read one;
- the section shows anything else: a heading inside a list or table, a picture, a `<details>` block or other HTML.

Only the record's own tables and lines are compared word for word; the text of a plain sentence is not. A way to make GitHub show a different record that gets past both is still possible in principle; the comparison makes it one that GitHub's own rendering would have to hide.

## What the check fails on

The check fails closed: anything it cannot read is a problem, not a skip.

1. The description has no `## Reviews` section, or more than one; anything in the list above; a round, table, field or row does not follow the format; a round is missing a field; `Open issues:` is missing.
2. A cited SHA is not a commit of the pull request (a range's `to`, a CI run's SHA, a fix commit), or a short SHA matches more than one. A range's `from` may instead be a commit the head descends from, named by its own SHA (a branch or tag name that looks like one is refused).
3. A range is not a range (`from` does not come before `to`), a round does not start where the last one ended, or the rounds' ranges together leave a commit of the pull request uncovered.
4. A round's CI run does not exist, is not a `ci.yml` run on `pull_request`, did not run on its stated SHA, did not succeed, or is not on the round's last commit.
5. The head's CI is not green. For each Actions workflow, the newest run on the head counts (by workflow file, so another workflow cannot stand in for the build by reusing a job name); `ci.yml` and `check-messages.yml` must have run on the pull request; for each other app's check (CodeQL, for one), the newest run of each name counts. Every one must have finished as success, neutral or skipped. This check's own workflow is left out. The check waits up to 60 minutes for the head's CI to finish, and only when the record holds otherwise.
6. A `Where` path is not a file at the round's last commit (a directory, link or submodule is not), or has fewer lines than cited.
7. A fix commit does not come after the round's last commit; a fixed finding's test file is not a file at the head, or does not define the named test (a `fn` under a `#[test]` attribute at the start of a line in Rust, a `test(` or `it(` call with that name in a script; a test inside a `//` or `/* */` comment does not count, nor in Rust one inside a string; in a script, a name inside a string that is not a test call, or a comment after a regular expression that holds a quote, can still be miscounted). Files are read through the contents API at that SHA, never code search.
8. A cited issue (`filed #N`, `Open issues:`) does not exist or is a pull request; a filed issue that is still open is not listed in `Open issues:`; an issue listed there is closed.
9. A `must-fix` or `should-fix` finding is `open`. On a bug-fix pull request (title starting `(fix)` or `(security)`), any finding left `open` fails, minor included (AGENTS.md §3).
10. The pull request has 250 commits or more (GitHub lists no more, so coverage cannot be checked), or the record needs more than 30 rounds, 100 findings, 800 API calls or a 256 KiB description.

Notes (shown, not failing): a `minor` finding still open on a standard pull request; a finding filed as an issue instead of fixed when it is `must-fix` or `should-fix`, or on a bug-fix pull request, which only the maintainer may decide (AGENTS.md §3).

## What it cannot check

It checks that what the record cites exists and agrees with GitHub. It cannot check that a review happened, that the reviewer was a fresh session (a session id is checked only for its form), that the date is when the review was done, that a test fails without its fix or that the fix commit touched what the finding names, that a finding's text is true, or that an issue's title matches its finding. The words of a plain sentence in the section are not read, and a picture or text elsewhere in the description can still claim a different record; only the record's own tables and lines are checked. On a bug-fix pull request, whether the maintainer agreed to send a finding to an issue is not recorded, so it is a note.

## Snapshot

The `snapshot-reviews` job runs on every event, has no concurrency group and makes no API call. It writes to its job summary, from the event that started the run: the SHA-256 of the whole description (over its UTF-8 bytes), the Reviews section's text as written (comments included, line endings as `\n`) with its SHA-256, the SHA-256 of the section as the check reads it (comments blanked), and on an edit the SHA-256 of the description and of the section the edit replaced (from the event's `changes`). So each version of the record that GitHub sent an event for stays in the run history, and a hash that differs from the last run's shows the record changed. Runs and their summaries are kept for the repository's log retention period, and anyone with write access to the repository can delete a run, so the snapshot shows edits to people who cannot.

The `verify-reviews` job checks the description from the same event (not a later live one) and repeats the section's hash next to its verdict. A newer event cancels an older `verify-reviews` run, so the check shown is the newest; the snapshot job is not cancelled.

## Why it runs this way

- `pull_request_target` runs the workflow file and script from the base branch, so a pull request cannot loosen the check it is judged by. It runs only on pull requests into `main`: `ci.yml`, whose runs a record cites, runs only on those, and GitHub may take this workflow from the default branch whatever the base. A pull request stacked on another branch is not checked until it is retargeted to `main`. Each job checks out the base commit only and reads the pull request from the event and the REST API; neither checks out, builds or runs pull request code.
- Because the workflow comes from `main`, a change to it or to the script takes effect only once it is merged; the pull request that adds or changes the check is checked by the copy already on `main`, if any.
- The token is read-only (`contents`, `pull-requests`, `issues`, `actions`, `checks`: read). The snapshot and the verdict go to job summaries, which need no write scope.
- The description and every file the script reads are untrusted. They are parsed with plain string handling, never evaluated, and never put on a command line; the run log switches workflow commands off while untrusted text prints.
- It is not a required status check. Making it one is a repository setting for the maintainer.
