import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';

import {
  CI_WORKFLOW,
  EXPECTED_WORKFLOWS,
  FINDING_COLUMNS,
  LIMITS,
  SELF_WORKFLOW,
  checkDescription,
  checkPullRequest,
  ciWaiter,
  definesTest,
  extractReviews,
  judgeHeadCi,
  makeGitHub,
  parseReviews,
  printSafely,
  report,
  snapshot,
  snapshotEvent,
  checkRendered,
  parseHtml,
  textOf,
  splitRow,
  stripComments,
  verifyReviews,
} from '../scripts/verify-reviews.mjs';

// A pull request on a straight line of history: BASE (on main), then C1, C2, C3 (the head).
const hex = (c) => c.repeat(40);
const BASE = hex('b');
const C1 = hex('1');
const C2 = hex('2');
const C3 = hex('3');
const LINE = [BASE, C1, C2, C3];
const short = (sha) => sha.slice(0, 7);
const CHECK_MESSAGES = '.github/workflows/check-messages.yml';

const run = (id, path, sha, conclusion = 'success', event = 'pull_request', status = 'completed') => ({ id, path, event, head_sha: sha, status, conclusion });

/** A stand-in for the GitHub API (the interface of makeGitHub), with every answer editable per test. */
function fakeGitHub(overrides = {}) {
  const files = {
    [`${C1}:src/lib.rs`]: 'line 1\nline 2\nline 3\n',
    [`${C3}:src/lib.rs`]: 'line 1\nline 2\nline 3\nline 4\n',
    [`${C3}:tests/unit.rs`]: 'fn helper() {}\n\n#[test]\n// it holds\nfn the_fix_holds() {}\n',
    [`${C3}:tests/ui.test.mjs`]: "test('the page shows it', () => {});\n",
  };
  const runs = {
    101: run(101, CI_WORKFLOW, C1),
    103: run(103, CI_WORKFLOW, C3),
    104: run(104, CI_WORKFLOW, C3, 'failure'),
    105: run(105, CHECK_MESSAGES, C1),
    106: run(106, CI_WORKFLOW, C1, 'success', 'push'),
  };
  const issues = { 12: { number: 12, state: 'open' }, 13: { number: 13, state: 'open', pull_request: {} }, 14: { number: 14, state: 'closed' } };
  const headRuns = [
    run(110, CI_WORKFLOW, C3, 'failure'),
    run(111, CI_WORKFLOW, C3),
    run(112, CHECK_MESSAGES, C3),
    run(113, SELF_WORKFLOW, C3, null, 'pull_request_target', 'in_progress'),
  ];
  const headChecks = [
    { id: 1, name: 'verify-reviews', app: { slug: 'github-actions' }, status: 'in_progress', conclusion: null },
    { id: 2, name: 'CodeQL', app: { slug: 'github-advanced-security' }, status: 'completed', conclusion: 'failure' },
    { id: 3, name: 'CodeQL', app: { slug: 'github-advanced-security' }, status: 'completed', conclusion: 'success' },
  ];
  const o = { runs, issues, workflowRuns: { [C3]: headRuns }, checks: { [C3]: headChecks }, prCommits: [C1, C2, C3], commits: {}, ...overrides, files: { ...files, ...overrides.extraFiles } };
  const resolve = (sha) => o.commits[sha] ?? LINE.find((c) => c.startsWith(sha)) ?? null;
  return {
    forgot: 0,
    async rendered() {
      return o.rendered ?? null;
    },
    async pull() {
      return { number: 7, head: { sha: C3 }, title: '(feat) A change', body: '' };
    },
    async prCommits() {
      return o.prCommits;
    },
    async commit(sha) {
      return resolve(sha);
    },
    async compare(from, to) {
      const a = LINE.indexOf(resolve(from));
      const b = LINE.indexOf(resolve(to));
      if (a < 0 || b < 0) return null;
      return { status: a < b ? 'ahead' : a === b ? 'identical' : 'behind', commits: a < b ? LINE.slice(a + 1, b + 1) : [] };
    },
    async fileAt(path, sha) {
      return o.files[`${sha}:${path}`] ?? null;
    },
    async run(id) {
      return o.runs[id] ?? null;
    },
    async workflowRuns(sha) {
      return o.workflowRuns[sha] ?? [];
    },
    async checkRuns(sha) {
      return o.checks[sha] ?? [];
    },
    async issue(n) {
      return o.issues[n] ?? null;
    },
    forgetCi() {
      this.forgot += 1;
    },
  };
}

const GOOD = `<!-- Title: start with the type tag. -->

## What this changes

Words.

\`\`\`
## Reviews
A section inside a fence is not the record.
\`\`\`

## Reviews

### Round 1

Prose here is allowed.

<!-- A comment on lines of its own
is hidden. -->

| Field | Value |
|---|---|
| Reviewer | \`cse_01AbCdEfGhIj\` |
| Date | 2026-12-12 |
| Commits | \`${short(BASE)}..${short(C1)}\` |
| CI | run 101 on \`${short(C1)}\` |

| # | Severity | Finding | Where | Status | Fix | Test |
|---|---|---|---|---|---|---|
| 1 | must-fix | The fix \\| with a pipe | \`src/lib.rs:2-3\` | fixed | \`${short(C2)}\` | \`tests/unit.rs :: the_fix_holds\` |
| 2 | should-fix | Another | \`src/lib.rs:1\` | fixed | ${short(C3)} | tests/ui.test.mjs :: the page shows it |
| 3 | minor | Later | - | filed #12 | - | - |

### Round 2

| Field | Value |
|---|---|
| Reviewer | session_01KlMnOpQr |
| Date | 2026-12-12 |
| Commits | ${short(C1)}..${C3} |
| CI | run 103 on ${short(C3)} |

No findings.

Open issues: #12

## Checklist

- [x] Everything.
`;

const pr = { number: 7, headSha: C3, title: '(feat) A change' };

// Most cases leave GitHub's rendering out; its own test below gives the fake API a rendering.
async function check(body, gh = fakeGitHub(), title = pr.title) {
  return checkPullRequest({ gh, number: 7, body, title, rendered: false });
}

test('Reviews record: a record that matches GitHub passes, and the parser reads every cell', async () => {
  const result = await check(GOOD);
  assert.deepEqual(result.problems, []);
  assert.deepEqual(result.notes, []);
  const parsed = parseReviews(extractReviews(GOOD).text);
  assert.equal(parsed.rounds.length, 2);
  const [r1, r2] = parsed.rounds;
  assert.equal(r1.reviewer, 'cse_01AbCdEfGhIj');
  assert.deepEqual(r1.commits, { from: short(BASE), to: short(C1) });
  assert.deepEqual(r1.ci, { id: '101', sha: short(C1) });
  assert.equal(r1.findings.length, 3);
  assert.deepEqual(r1.findings[0].where, { path: 'src/lib.rs', from: 2, to: 3 });
  assert.deepEqual(r1.findings[0].test, { file: 'tests/unit.rs', name: 'the_fix_holds' });
  assert.deepEqual(r1.findings[1].test, { file: 'tests/ui.test.mjs', name: 'the page shows it' });
  assert.equal(r1.findings[2].issue, 12);
  assert.equal(r2.noFindings, true);
  assert.deepEqual(r2.commits, { from: short(C1), to: C3 });
  assert.deepEqual(parsed.openIssues, [12]);
});

test('Reviews record: the section is cut where GitHub ends it, with comments blanked and line endings normalized', () => {
  const { text, count } = extractReviews(GOOD);
  assert.equal(count, 1, 'the fenced "## Reviews" is not counted');
  assert.ok(text.startsWith('## Reviews\n\n### Round 1'));
  assert.ok(text.endsWith('Open issues: #12\n\n'), 'the section ends at the next level-two heading');
  assert.ok(!text.includes('A comment') && text.includes(`Prose here is allowed.\n\n${' '.repeat(34)}\n${' '.repeat(14)}\n\n| Field`), 'a comment becomes spaces');
  assert.equal(extractReviews(GOOD).raw, text.replace(`${' '.repeat(34)}\n${' '.repeat(14)}`, '<!-- A comment on lines of its own\nis hidden. -->'), 'raw keeps what the description holds');
  assert.equal(extractReviews(GOOD.replace(/\n/g, '\r\n')).text, text, 'CRLF reads the same');
  assert.deepEqual(extractReviews('no section'), { text: null, raw: null, count: 0 });
  assert.equal(extractReviews(`${GOOD}\n## Reviews\n`).count, 2);
  assert.ok(!extractReviews(`${GOOD}\n## Reviews\nlater\n`).text.includes('later'), 'a second section ends the first');
  assert.deepEqual(splitRow('| a | b \\| c | `d` |'), ['a', 'b | c', '`d`']);
  assert.equal(stripComments('a\n\n<!-- b\nc -->\n```\n<!-- e -->\n```'), `a\n\n${' '.repeat(6)}\n${' '.repeat(5)}\n\`\`\`\n<!-- e -->\n\`\`\``, 'a comment spans lines, but not inside a fence');
});

// Ways to make GitHub show something other than what the script reads. Each must fail.
const RENDER_CASES = [
  ['the record hidden in a comment', (b) => b.replace('## Reviews\n\n### Round 1', '<!--\n## Reviews\n\n### Round 1').replace('Open issues: #12', 'Open issues: #12\n-->'), /no "## Reviews" section/],
  ['an unclosed comment hides the rest', (b) => b.replace('## Reviews\n\n### Round 1', '<!--\n\n## Reviews\n\n### Round 1'), /no "## Reviews" section/],
  ['a heading with an indent', (b) => b.replace('\n## Reviews\n\n### Round 1', '\n ## Reviews\n\n### Round 1'), /must be exactly "## Reviews"/],
  ['a lowercase heading', (b) => `${b}\n## reviews\n`, /must be exactly "## Reviews"/],
  ['a closed heading', (b) => `${b}\n## Reviews ##\n`, /must be exactly "## Reviews"/],
  ['a heading at another level', (b) => `${b}\n### Review\n`, /must be exactly "## Reviews"/],
  ['a heading with more words', (b) => `${b}\n## Code reviews\n`, /must be exactly "## Reviews"/],
  ['a heading with a Cyrillic letter', (b) => `${b}\n## R\u0435views\n`, /must be exactly "## Reviews"/],
  ['a heading with an invisible character', (b) => `${b}\n## Re\u200bviews\n`, /must be exactly "## Reviews"/],
  ['an underlined heading', (b) => `${b}\nReviews\n=======\n`, /makes that text a heading/],
  ['an underlined heading with dashes', (b) => `${b}\nReviews\n--\n`, /makes that text a heading/],
  ['an underlined heading over two lines', (b) => `${b}\nSee the\nReviews\n===\n`, /makes that text a heading/],
  ['an HTML heading', (b) => `${b}\n<h2>Reviews</h2>\n`, /HTML is not allowed/],
  ['a carriage return alone', (b) => b.replace('Words.', 'Words.\rMore.'), /carriage return/],
  ['an HTML block above the heading', (b) => b.replace('\n## Reviews\n\n### Round 1', '\n<div>\n## Reviews\n\n### Round 1'), /"## Reviews" comes after a blank line/],
  ['a pre block that runs past blank lines', (b) => b.replace('Words.', '<pre>\nWords.'), /HTML is not allowed/],
  ['a processing instruction', (b) => b.replace('Words.', '<?x\nWords.'), /HTML is not allowed/],
  ['a CDATA block', (b) => b.replace('Words.', '<![CDATA[\nWords.'), /HTML is not allowed/],
  ['a declaration', (b) => b.replace('Words.', '<!X\nWords.'), /HTML is not allowed/],
  ['a comment inside a line', (b) => b.replace('Words.', 'Words <!-- x -->.'), /an HTML comment goes on lines of its own/],
  ['a comment inside a line that never closes', (b) => b.replace('Words.', 'Words <!-- x'), /an HTML comment goes on lines of its own/],
  ['a comment beside code', (b) => b.replace('Words.', 'Words `x` <!-- y -->.'), /an HTML comment goes on lines of its own/],
  ['a comment opened at the end of a row', (b) => b.replace('| 3 | minor | Later | - | filed #12 | - | - |', '| 3 | minor | Later | - | filed #12 | - | - | <!--'), /an HTML comment goes on lines of its own/],
  ['a comment ended early with --!>', (b) => b.replace('Words.', 'Words.\n\n<!-- a --!> b -->'), /write an HTML comment as/],
  ['a comment GitHub may read differently', (b) => b.replace('Words.', 'Words.\n\n<!--> x -->'), /write an HTML comment as/],
  ['a comment not after a blank line', (b) => b.replace('Words.', 'Words.\n<!-- x -->'), /an HTML comment starts after a blank line/],
  ['text after a comment', (b) => b.replace('Words.', 'Words.\n\n<!-- x --> shown'), /text after "-->"/],
  ['a comment that is never closed', (b) => `${b}\n<!-- x\n`, /never closed/],
  ['a fence in a list item', (b) => b.replace('Words.', '- Words.\n  ```'), /a code fence starts in the first column/],
  ['a fence on a list marker line', (b) => b.replace('Words.', '- ```\n\nWords.'), /a code fence starts in the first column, on a line of its own/],
  ['a comment indented into a list item', (b) => b.replace('Words.', '- Words.\n\n  <!-- x -->'), /an HTML comment starts in the first column/],
  ['HTML after a code span that runs across lines', (b) => b.replace('Words.', 'Uses the `foo\n` helper <details> and `bar`.'), /leaves a backtick open/],
  ['a heading inside a list item', (b) => `${b}\n- ## Reviews\n`, /must be exactly "## Reviews"/],
  ['a heading inside a quote', (b) => `${b}\n> ## Reviews\n`, /must be exactly "## Reviews"/],
  ['a heading inside a quote with no space', (b) => `${b}\n>## Reviews\n`, /must be exactly "## Reviews"/],
  ['a heading with a combining joiner', (b) => `${b}\n## Rev\u034fiews\n`, /must be exactly "## Reviews"/],
  ['a heading with a variation selector', (b) => `${b}\n## Reviews\ufe0f\n`, /must be exactly "## Reviews"/],
  ['HTML after a code span that runs from a list item into the next', (b) => b.replace('Words.', 'x `\n- a `\nb ` <details open><summary>s</summary> `'), /leaves a backtick open/],
  ['HTML after a code span that runs across the lines of a quote', (b) => b.replace('Words.', '> x `\n> `<b>` y'), /leaves a backtick open/],
  ['HTML after a code span that runs into an item numbered 2', (b) => b.replace('Words.', 'x `\n2. `<b>` y'), /leaves a backtick open/],
  ['HTML after a code span that runs into an empty item', (b) => b.replace('Words.', 'x `\n*\n`<b>` y'), /leaves a backtick open/],
  ['a heading in a nested list item', (b) => `${b}\n- a\n  - b\n\n    ## Reviews\n`, /must be exactly "## Reviews"/],
  ['HTML after a code span that runs across a lazy line into the quote', (b) => b.replace('Words.', '> a `\nb\n> `<b>` y'), /leaves a backtick open/],
  ['HTML after a code span that runs into a tab-indented item', (b) => b.replace('Words.', 'x `\n\t- `<b>` y'), /leaves a backtick open/],
  ['HTML after a code span that runs into an item numbered 2 inside an item', (b) => b.replace('Words.', '- a `\n  2. `<b>` y'), /leaves a backtick open/],
  ['HTML after a code span that runs into a pipe line that is not a table', (b) => b.replace('Words.', 'x `\n| `<b>` y'), /leaves a backtick open/],
  ['HTML after a code span that runs into what is not a table, its separator being short', (b) => b.replace('Words.', 'x `\n| a | `<b>` |\n|---|'), /leaves a backtick open/],
  ['HTML after a code span that runs into a header with an escaped backslash', (b) => b.replace('Words.', 'a `x\n| y` <b> `z \\\\| w |\n| --- | --- |'), /leaves a backtick open/],
  ['HTML after a code span that runs into a header that is a lone pipe', (b) => b.replace('Words.', 'a `x\n|\n| --- |\n| y` <b> `z |'), /leaves a backtick open/],
  ['HTML after a code span that runs into a lazy table header in a list item', (b) => b.replace('Words.', '- a `x\n| y` <b> `z |\n| --- |'), /leaves a backtick open/],
  ['HTML after a code span that runs into a lazy table header in a quote', (b) => b.replace('Words.', '> a `x\n| y` <b> `z |\n| --- |'), /leaves a backtick open/],
  ['HTML after a code span that runs past a quote marker indented by a tab', (b) => b.replace('Words.', '> a `x\n>\t  >\n> y` <b>z</b> `w'), /leaves a backtick open/],
  ['HTML after a code span that runs past a quote marker indented as code', (b) => b.replace('Words.', '> a `x\n>     >\n> y` <b>z</b> `w'), /leaves a backtick open/],
  ['an underlined heading in a quote', (b) => `${b}\n> Reviews\n> ---\n`, /makes that text a heading/],
  ['an underlined heading in a nested list item', (b) => `${b}\n- a\n  - b\n\n    Reviews\n    -------\n`, /makes that text a heading/],
  ['"No findings." glued to prose', (b) => b.replace('No findings.', 'Clean.\nNo findings.'), /"No findings\." stands alone/],
  ['"Open issues:" glued to a list', (b) => b.replace('Open issues: #12', '- a\nOpen issues: #12'), /"Open issues: #12" stands alone/],
  ['a round heading inside a list item in the section', (b) => b.replace('No findings.', 'No findings.\n\n- ### Round 3'), /not a round heading, table/],
  ['a doubled backslash before a pipe in a row', (b) => b.replace('| Later |', '| Later \\\\| x |'), /splits differently on GitHub/],
  ['HTML between backticks in two cells', (b) => b.replace('| Later |', '| `Later | <b>x</b> | y` |'), /HTML is not allowed/],
  ['a row without pipes still in the table', (b) => b.replace('| 3 | minor | Later | - | filed #12 | - | - |', '| 3 | minor | Later | - | filed #12 | - | - |\n4 | must-fix | Hidden | - | open | - | -'), /every line of a table starts and ends with "\|"/],
  ['a separator with too few cells', (b) => b.replace('|---|---|---|---|---|---|---|', '|---|---|---|---|---|---|'), /the separator row has 6 cells and the header 7/],
  ['a row with too few cells', (b) => b.replace('| 3 | minor | Later | - | filed #12 | - | - |', '| 3 | minor | Later |'), /the header has 7 cells and this row 3/],
  ['a table glued to prose', (b) => b.replace('Prose here is allowed.\n\n<!-- A comment on lines of its own\nis hidden. -->\n\n', 'Prose.\n'), /a table starts after a blank line or a heading/],
  ['HTML in the section', (b) => b.replace('Prose here is allowed', '<details>Prose here is allowed'), /HTML is not allowed/],
  ['HTML in a row', (b) => b.replace('| Later |', '| Later <b>x</b> |'), /HTML is not allowed/],
  ['a code span that runs from a list item into a paragraph', (b) => b.replace('Prose here is allowed.', '- a `\nb <b>x</b> `'), /HTML is not allowed|leaves a backtick open/],
  ['an indented line, which is code', (b) => b.replace('Prose here is allowed', '    Prose here is allowed'), /not a round heading, table/],
  ['a fence inside the section', (b) => b.replace('No findings.', '```\nNo findings.\n```'), /not a round heading, table/],
  ['a backtick line that is not a fence', (b) => b.replace('Prose here is allowed', '```a`b'), /not a round heading, table/],
  ['prose with a pipe', (b) => b.replace('Prose here is allowed', 'Prose | here'), /not a round heading, table/],
  ['a quote', (b) => b.replace('Prose here is allowed', '> Prose here'), /not a round heading, table/],
  ['a rule under prose', (b) => b.replace('Prose here is allowed.', 'Prose\n---'), /not a round heading, table/],
];

test('Reviews record: anything GitHub could render differently from how the check reads it fails', async () => {
  for (const [name, edit, expected] of RENDER_CASES) {
    const body = edit(GOOD);
    assert.notEqual(body, GOOD, `${name}: the edit applies`);
    const result = await check(body);
    assert.ok(result.problems.some((p) => expected.test(p)), `${name}: expected ${expected}, got ${JSON.stringify(result.problems)}`);
  }
  assert.deepEqual(checkDescription(GOOD), [], 'the good description has no rendering problem');
  assert.deepEqual(checkDescription('<!-- a -->\n## Reviews\n'), [], 'a comment line is a blank line before the heading');
  assert.deepEqual(checkDescription('Use `<b>` and `<!--`, <https://example.com/a> and <me@example.com>.\n'), [], 'code and autolinks are not HTML');
  assert.deepEqual(checkDescription('Not \\<b> HTML.\n'), [], 'an escaped < is not HTML');
  assert.deepEqual(checkDescription('## Preview\n\n- a list item\n'), [], 'a heading that only contains the letters is not refused');
  assert.ok(checkDescription('x `\n- `<b>` y\n').length > 0, 'a code span left open runs on into a list item below it, which fails closed');
  assert.deepEqual(checkDescription('x `\n\n- `<b>` y\n'), [], 'a blank line ends it');
  assert.deepEqual(checkDescription('> x `\n>\n> `<b>` y\n'), [], 'so does a blank line inside a quote');
  assert.deepEqual(checkDescription('> > x `\n> >\n> > `<b>` y\n'), [], 'also in a nested quote');
  assert.deepEqual(checkDescription('x `\n***\n`<b>` y\n'), [], 'and a thematic break');
  assert.deepEqual(checkDescription('x `\n\n| a |\n|---|\n| `<b>` |\n'), [], 'a table after a blank line reads its own code spans');
  assert.deepEqual(checkDescription('## ⚠\ufe0f Breaking changes\n\n## Cafe\u0301 notes\n'), [], 'the line reader does not take an emoji with a variation selector, or a combining accent, as naming reviews (GitHub\'s rendering then refuses the accent as a letter outside plain ASCII)');
  assert.equal(extractReviews('```a`b\n## Reviews\n').count, 1, 'a backtick line with a backtick in its info string opens no fence');
});

// Each format mistake fails, with a message that names it. Every row edits the good record once.
const FORMAT_CASES = [
  ['two sections', (b) => b.replace('## Checklist', '## Reviews'), /more than one "## Reviews" section/],
  ['rounds out of order', (b) => b.replace('### Round 2', '### Round 3'), /expected Round 2, found Round 3/],
  ['a round heading with more words', (b) => b.replace('### Round 2', '### Round 2 (fixes)'), /unexpected heading/],
  ['another heading', (b) => b.replace('No findings.', 'No findings.\n\n#### Notes'), /unexpected heading/],
  ['a missing field', (b) => b.replace(/\| Date \| 2026-12-12 \|\n/, ''), /Round 1: .*no Date row/],
  ['an unknown field', (b) => b.replace('| Date | 2026-12-12 |', '| Day | 2026-12-12 |'), /unknown field "Day"/],
  ['a field given twice', (b) => b.replace('| Date | 2026-12-12 |', '| Date | 2026-12-12 |\n| Date | 2026-12-13 |'), /field "Date" given twice/],
  ['a date that does not exist', (b) => b.replace('| Date | 2026-12-12 |', '| Date | 2026-02-30 |'), /Date must be a real date/],
  ['a reviewer that is not a session id', (b) => b.replace('`cse_01AbCdEfGhIj`', 'fresh session'), /Reviewer must be/],
  ['a range that is not a range', (b) => b.replace(`\`${short(BASE)}..${short(C1)}\``, `\`${short(C1)}\``), /Commits must be a range/],
  ['a CI cell without a run', (b) => b.replace('run 101 on', 'green on'), /CI must read "run <id> on <sha>"/],
  ['an unknown severity', (b) => b.replace('| 1 | must-fix |', '| 1 | blocker |'), /severity must be one of/],
  ['an unknown status', (b) => b.replace('| fixed | `2', '| done | `2'), /Status must be/],
  ['filed without an issue', (b) => b.replace('filed #12', 'filed'), /a filed finding names its issue/],
  ['an issue on a fixed row', (b) => b.replace(`| fixed | \`${short(C2)}\``, `| fixed #12 | \`${short(C2)}\``), /only a filed finding names an issue/],
  ['fixed without a commit', (b) => b.replace(`| fixed | \`${short(C2)}\``, '| fixed | - '), /names its fix commit/],
  ['fixed without a test', (b) => b.replace('`tests/unit.rs :: the_fix_holds`', '-'), /names its test/],
  ['a test with no name', (b) => b.replace('`tests/unit.rs :: the_fix_holds`', '`tests/unit.rs`'), /names its test as "path :: test name"/],
  ['a test in a file that holds no tests', (b) => b.replace('`tests/unit.rs :: the_fix_holds`', '`README.md :: the_fix_holds`'), /names its test as "path :: test name"/],
  ['a commit on a row not fixed', (b) => b.replace('| filed #12 | - |', `| filed #12 | ${short(C2)} |`), /only a fixed finding names a fix commit/],
  ['a test on a row not fixed', (b) => b.replace('filed #12 | - | - |', 'filed #12 | - | tests/unit.rs |'), /only a fixed finding names a test/],
  ['a Where that is not path:line', (b) => b.replace('`src/lib.rs:2-3`', '`src/lib.rs`'), /Where must be/],
  ['a Where that climbs out', (b) => b.replace('`src/lib.rs:2-3`', '`../x.rs:2`'), /Where must be/],
  ['a Where through "."', (b) => b.replace('`src/lib.rs:2-3`', '`src/./lib.rs:2`'), /Where must be/],
  ['a backwards line span', (b) => b.replace('`src/lib.rs:2-3`', '`src/lib.rs:3-2`'), /Where must be/],
  ['findings out of order', (b) => b.replace('| 2 | should-fix |', '| 4 | should-fix |'), /expected 2, found "4"/],
  ['an unknown table', (b) => b.replace('| # | Severity | Finding | Where | Status | Fix | Test |\n', '| # | Severity | Finding | Where | Status | Fix | Tests |\n'), /unknown table/],
  ['a table without a separator', (b) => b.replace('|---|---|\n| Reviewer | session_', '| Reviewer | session_'), /header row and a separator row/],
  ['a table outside a round', (b) => b.replace('Open issues: #12', 'Open issues: #12\n\n| Field | Value |\n|---|---|'), /a table outside a round/],
  ['no findings and no table', (b) => b.replace('No findings.', ''), /Round 2: a round lists its findings/],
  ['no findings and a table', (b) => b.replace('Prose here is allowed', 'No findings.\n\nProse here is allowed'), /says "No findings." but lists findings/],
  ['no Open issues line', (b) => b.replace('Open issues: #12', ''), /ends with an "Open issues:" line/],
  ['two Open issues lines', (b) => b.replace('Open issues: #12', 'Open issues: #12\n\nOpen issues: none'), /more than one "Open issues:" line/],
  ['an Open issues line that is not a list', (b) => b.replace('Open issues: #12', 'Open issues: twelve'), /lists issue numbers/],
  ['an Open issues line before a round', (b) => b.replace('### Round 2', 'Open issues: none\n\n### Round 2'), /comes after the last round/],
];

// GitHub's rendering of GOOD, written the way the API's body_html writes it: comments gone, tables in a
// wrapper, code in <code>, commit SHAs and issue numbers as links.
const commitLink = (sha) => `<a class="commit-link" href="https://github.com/o/r/commit/${sha}"><tt>${short(sha)}</tt></a>`;
const GOOD_HTML = `<h2 dir="auto">What this changes</h2>
<p dir="auto">Words.</p>
<div class="snippet-clipboard-content notranslate position-relative overflow-auto"><pre class="notranslate"><code>## Reviews
A section inside a fence is not the record.
</code></pre></div>
<h2 dir="auto">Reviews</h2>
<h3 dir="auto">Round 1</h3>
<p dir="auto">Prose here is allowed.</p>
<markdown-accessiblity-table><table role="table">
<thead><tr><th>Field</th><th>Value</th></tr></thead>
<tbody>
<tr><td>Reviewer</td><td><code class="notranslate">cse_01AbCdEfGhIj</code></td></tr>
<tr><td>Date</td><td>2026-12-12</td></tr>
<tr><td>Commits</td><td><code class="notranslate">${short(BASE)}..${short(C1)}</code></td></tr>
<tr><td>CI</td><td>run 101 on <code class="notranslate">${short(C1)}</code></td></tr>
</tbody></table></markdown-accessiblity-table>
<markdown-accessiblity-table><table role="table">
<thead><tr><th>#</th><th>Severity</th><th>Finding</th><th>Where</th><th>Status</th><th>Fix</th><th>Test</th></tr></thead>
<tbody>
<tr><td>1</td><td>must-fix</td><td>The fix | with a pipe</td><td><code class="notranslate">src/lib.rs:2-3</code></td><td>fixed</td><td><code class="notranslate">${short(C2)}</code></td><td><code class="notranslate">tests/unit.rs :: the_fix_holds</code></td></tr>
<tr><td>2</td><td>should-fix</td><td>Another</td><td><code class="notranslate">src/lib.rs:1</code></td><td>fixed</td><td>${commitLink(C3)}</td><td>tests/ui.test.mjs :: the page shows it</td></tr>
<tr><td>3</td><td>minor</td><td>Later</td><td>-</td><td>filed <a class="issue-link js-issue-link" href="https://github.com/o/r/issues/12">#12</a></td><td>-</td><td>-</td></tr>
</tbody></table></markdown-accessiblity-table>
<h3 dir="auto">Round 2</h3>
<markdown-accessiblity-table><table role="table">
<thead><tr><th>Field</th><th>Value</th></tr></thead>
<tbody>
<tr><td>Reviewer</td><td>session_01KlMnOpQr</td></tr>
<tr><td>Date</td><td>2026-12-12</td></tr>
<tr><td>Commits</td><td>${short(C1)}..${commitLink(C3)}</td></tr>
<tr><td>CI</td><td>run 103 on ${commitLink(C3)}</td></tr>
</tbody></table></markdown-accessiblity-table>
<p dir="auto">No findings.</p>
<p dir="auto">Open issues: <a class="issue-link js-issue-link" href="https://github.com/o/r/issues/12">#12</a></p>
<h2 dir="auto">Checklist</h2>
<ul class="contains-task-list">
<li class="task-list-item"><input type="checkbox" disabled="" class="task-list-item-checkbox" checked=""> Everything.</li>
</ul>
`;
const SECTION_START = '<h2 dir="auto">Reviews</h2>';
const SECTION_END = '<h2 dir="auto">Checklist</h2>';

// Renderings in which GitHub shows the reader something other than the record the check read.
const SHOWN_CASES = [
  ['the record collapsed in a details block', (h) => h.replace(SECTION_START, `<details><summary>Changelog</summary>${SECTION_START}`).replace(SECTION_END, `</details>${SECTION_END}`), /does not show a "Reviews" heading at the top level/],
  ['the record inside a quote', (h) => h.replace(SECTION_START, `<blockquote>${SECTION_START}`).replace(SECTION_END, `</blockquote>${SECTION_END}`), /does not show a "Reviews" heading at the top level/],
  ['a second record shown with emphasis in its heading', (h) => h.replace('<h2 dir="auto">What this changes</h2>', '<h2 dir="auto">Rev<em>i</em>ews</h2>'), /more than one "Reviews" heading/],
  ['a heading written with an entity', (h) => h.replace('<h2 dir="auto">What this changes</h2>', '<h2 dir="auto">Re&#118;iews</h2>'), /more than one "Reviews" heading/],
  ['a heading with an invisible character', (h) => h.replace('<h2 dir="auto">What this changes</h2>', '<h2 dir="auto">Re&#x200B;views</h2>'), /more than one "Reviews" heading/],
  ['a heading with a combining joiner', (h) => h.replace('<h2 dir="auto">What this changes</h2>', '<h2 dir="auto">Rev&#x34F;iews</h2>'), /more than one "Reviews" heading/],
  ['a heading with a variation selector', (h) => h.replace('<h2 dir="auto">What this changes</h2>', '<h2 dir="auto">Reviews&#xFE0F;</h2>'), /more than one "Reviews" heading/],
  ['a full-width heading', (h) => h.replace('<h2 dir="auto">What this changes</h2>', '<h2 dir="auto">Ｒｅｖｉｅｗｓ</h2>'), /more than one "Reviews" heading/],
  ['a heading in another script', (h) => h.replace('<h2 dir="auto">What this changes</h2>', '<h2 dir="auto">Rеviews</h2>'), /letters outside plain ASCII/],
  ['another heading that names reviews', (h) => h.replace('<h2 dir="auto">What this changes</h2>', '<h3 dir="auto">Code reviews</h3>'), /could pass for the record's/],
  ['a value GitHub shows differently', (h) => h.replace('<td>fixed</td><td><code class="notranslate">1111111', '<td>open</td><td><code class="notranslate">1111111').replace(`<td>fixed</td><td><code class="notranslate">${short(C2)}`, `<td>open</td><td><code class="notranslate">${short(C2)}`), /cell 5 shows "open" on GitHub but reads "fixed"/],
  ['cells merged on GitHub', (h) => h.replace('<td>Another</td><td><code class="notranslate">src/lib.rs:1</code></td>', '<td>Another src/lib.rs:1</td>'), /has 6 cells on GitHub and 7 as read/],
  ['a round heading GitHub shows inside a list', (h) => h.replace('<h3 dir="auto">Round 2</h3>', '<ul><li><h3>Round 2</h3></li></ul>'), /heading inside a list/],
  ['a picture in the section', (h) => h.replace('<p dir="auto">Prose here is allowed.</p>', '<p dir="auto">Prose here is allowed. <img src="x.png" alt="a clean record"></p>'), /<img>/],
  ['loose HTML in the section', (h) => h.replace('<p dir="auto">No findings.</p>', '<details><summary>No findings.</summary></details>'), /shows a details where the check read a p/],
  ['text GitHub shows where the check read none', (h) => h.replace('<p dir="auto">No findings.</p>', '<p dir="auto">No findings.</p><p dir="auto">Round 3 was clean.</p>'), /GitHub shows a p where the check read nothing/],
  ['the open issues line shown differently', (h) => h.replace('Open issues: <a', 'Open issues: none <a'), /GitHub shows "Open issues: none #12" where the check read "Open issues: #12"/],
];

test("Reviews record: GitHub's own rendering must show the same record the check read", async () => {
  const gh = (html, body = GOOD) => fakeGitHub({ rendered: { body, body_html: html } });
  const run = (html, body) => checkPullRequest({ gh: gh(html, body), number: 7, body: GOOD, title: pr.title });
  let result = await run(GOOD_HTML);
  assert.deepEqual(result.problems, [], 'the rendering of the good record matches it');
  result = await run(GOOD_HTML, GOOD.replace(/\n/g, '\r\n'));
  assert.deepEqual(result.problems, [], 'line endings do not count as a change');
  assert.deepEqual(checkRendered('<h2 dir="auto">Reviews</h2><h3 dir="auto">Round 1</h3><p dir="auto">Prose here.\n2. item</p>', '## Reviews\n\n### Round 1\n\nProse here.\n2. item\n'), [], 'an item numbered 2 under prose stays in the paragraph, as on GitHub');
  for (const [name, edit, expected] of SHOWN_CASES) {
    const html = edit(GOOD_HTML);
    assert.notEqual(html, GOOD_HTML, `${name}: the edit applies`);
    const problems = checkRendered(html, extractReviews(GOOD).text);
    assert.ok(problems.some((p) => expected.test(p)), `${name}: expected ${expected}, got ${JSON.stringify(problems)}`);
  }
  result = await run(GOOD_HTML, `${GOOD}\nedited`);
  assert.match(result.problems.join('\n'), /the description changed after this check started/);
  result = await checkPullRequest({ gh: fakeGitHub(), number: 7, body: GOOD, title: pr.title });
  assert.match(result.problems.join('\n'), /GitHub did not return its rendering/);

  const tree = parseHtml('<p>a &amp; b &#60;c&gt; &#x41;<br>d<a class="anchor"><svg>x</svg>hidden</a></p>');
  assert.equal(textOf(tree), 'a & b <c> Ad', 'entities decode; heading anchors and icons are not text');
});

test('Reviews record: every format mistake fails closed, with a message that names it', async () => {
  for (const [name, edit, expected] of FORMAT_CASES) {
    const body = edit(GOOD);
    assert.notEqual(body, GOOD, `${name}: the edit applies`);
    const result = await check(body);
    assert.ok(result.problems.some((p) => expected.test(p)), `${name}: expected ${expected}, got ${JSON.stringify(result.problems)}`);
  }
  const noRound = parseReviews('## Reviews\n\nOpen issues: none\n');
  assert.ok(noRound.problems.some((p) => /no "### Round N" heading/.test(p)));
});

test('Reviews record: the limits on rounds, findings and size fail the check instead of running long', async () => {
  const round = (n) => `### Round ${n}\n\n| Field | Value |\n|---|---|\n| Reviewer | cse_01AbCdEfGhIj |\n| Date | 2026-12-12 |\n| Commits | aaaaaaa..aaaaaaa |\n| CI | run 1 on aaaaaaa |\n\nNo findings.\n\n`;
  const many = `## Reviews\n\n${Array.from({ length: LIMITS.rounds + 1 }, (_, i) => round(i + 1)).join('')}Open issues: none\n`;
  assert.ok(parseReviews(many).problems.includes(`more than ${LIMITS.rounds} rounds`));
  const row = (n) => `| ${n} | minor | x | - | open | - | - |`;
  const table = `| # | Severity | Finding | Where | Status | Fix | Test |\n|---|---|---|---|---|---|---|\n${Array.from({ length: LIMITS.findings + 1 }, (_, i) => row(i + 1)).join('\n')}`;
  const findings = `## Reviews\n\n${round(1).replace('No findings.', table)}Open issues: none\n`;
  assert.ok(parseReviews(findings).problems.includes(`more than ${LIMITS.findings} findings`));
  const huge = await check(`${GOOD}${'x'.repeat(LIMITS.bodyBytes)}`);
  assert.deepEqual(huge.problems, [`the description is larger than ${LIMITS.bodyBytes} bytes`]);
  const commits = Array.from({ length: LIMITS.prCommits }, (_, i) => i.toString(16).padStart(40, '0'));
  const tooMany = await check(GOOD, fakeGitHub({ prCommits: commits }));
  assert.ok(tooMany.problems.some((p) => /250 or more commits/.test(p)));
});

// Each rule checked against GitHub, one invented or wrong-kind citation at a time.
const ROUND_2 = `| Commits | ${short(C1)}..${C3} |`;
const FIX_1 = `| fixed | \`${short(C2)}\` | \`tests/unit.rs :: the_fix_holds\` |`;
const VERIFY_CASES = [
  ['an invented SHA as a range end', (b) => b.replace(ROUND_2, `| Commits | ${short(C1)}..deadbee |`), {}, /Round 2 Commits: deadbee is not a commit of this pull request/],
  ['an invented fix commit', (b) => b.replace(`| fixed | \`${short(C2)}\``, '| fixed | `deadbee`'), {}, /finding 1 Fix: deadbee is not a commit of this pull request/],
  ['an invented SHA for a CI run', (b) => b.replace(`run 103 on ${short(C3)}`, 'run 103 on deadbee'), {}, /Round 2 CI: deadbee is not a commit of this pull request/],
  ['a range start that does not exist', (b) => b.replace(`${short(BASE)}..`, 'cafef00..'), {}, /cafef00 is not a commit in this repository/],
  ['a branch name that looks like a SHA', (b) => b.replace(`${short(BASE)}..`, 'abcdef1..'), { commits: { abcdef1: BASE } }, /abcdef1 is not a commit in this repository/],
  ['a range start the head does not descend from', (b) => b, { compareBaseOff: true }, /is not a commit of this pull request or a base it starts from/],
  ['an ambiguous prefix', (b) => b, { prCommits: [C1, `${short(C1)}${'a'.repeat(33)}`, C2, C3] }, /1111111 matches more than one commit/],
  ['a backwards range', (b) => b.replace(ROUND_2, `| Commits | ${C3}..${short(C1)} |`), {}, /is not a range/],
  ['a round that does not start where the last ended', (b) => b.replace(ROUND_2, `| Commits | ${short(BASE)}..${C3} |`), {}, /Round 2 Commits: starts at bbbbbbb, but Round 1 ended at 1111111/],
  ['a commit no round covers', (b) => b.replace(ROUND_2, `| Commits | ${short(C2)}..${C3} |`), {}, /no round covers 1 commit\(s\) of this pull request: 2222222/],
  ['a CI run that does not exist', (b) => b.replace('run 103 on', 'run 999 on'), {}, /run 999 does not exist/],
  ['a CI run from another workflow', (b) => b.replace('run 101 on', 'run 105 on'), {}, /run 105 is \.github\/workflows\/check-messages\.yml on pull_request, not the build and test pipeline/],
  ['a CI run from a push', (b) => b.replace('run 101 on', 'run 106 on'), {}, /run 106 is \.github\/workflows\/ci\.yml on push/],
  ['a CI run on another SHA', (b) => b.replace(`run 103 on ${short(C3)}`, `run 101 on ${short(C3)}`), {}, /run 101 ran on 1111111, not 3333333/],
  ['a CI run that failed', (b) => b.replace('run 103 on', 'run 104 on'), {}, /run 104 did not succeed \(completed, failure\)/],
  ["a CI run not on the round's last commit", (b) => b.replace(`run 103 on ${short(C3)}`, `run 101 on ${short(C1)}`), {}, /the run is on 1111111, but the round's last commit is 3333333/],
  ['a Where file that does not exist', (b) => b.replace('`src/lib.rs:2-3`', '`src/gone.rs:2`'), {}, /src\/gone\.rs is not a file at 1111111/],
  ['a Where that is a directory', (b) => b.replace('`src/lib.rs:2-3`', '`src:1`'), {}, /src is not a file at 1111111/],
  ['a Where line past the end', (b) => b.replace('`src/lib.rs:2-3`', '`src/lib.rs:2-4`'), {}, /has 3 lines at 1111111, so line 4 does not exist/],
  ['a fix inside the reviewed commits', (b) => b.replace(`| fixed | \`${short(C2)}\``, `| fixed | \`${short(C1)}\``), {}, /finding 1 Fix: 1111111 does not come after the round's last commit 1111111/],
  ['a test file missing at the head', (b) => b.replace('tests/unit.rs :: the_fix_holds', 'tests/gone.rs :: the_fix_holds'), {}, /test file tests\/gone\.rs is not a file at the head/],
  ['a test name the file does not define', (b) => b.replace(':: the_fix_holds', ':: the_fix_hold'), {}, /defines no test "the_fix_hold"/],
  ['a Rust function that is not a test', (b) => b.replace(':: the_fix_holds', ':: helper'), {}, /defines no test "helper"/],
  ['an issue that does not exist', (b) => b.replace('filed #12', 'filed #99'), {}, /issue #99 does not exist/],
  ['a pull request filed as an issue', (b) => b.replace('filed #12', 'filed #13'), {}, /#13 is a pull request, not an issue/],
  ['a pull request in Open issues', (b) => b.replace('Open issues: #12', 'Open issues: #12, #13'), {}, /Open issues: #13 is a pull request, not an issue/],
  ['a closed issue in Open issues', (b) => b.replace('Open issues: #12', 'Open issues: #12, #14'), {}, /Open issues: #14 is closed, not open/],
  ['a filed issue left out of Open issues', (b) => b.replace('Open issues: #12', 'Open issues: none'), {}, /#12 is open but not listed in "Open issues:"/],
  ['a must-fix still open', (b) => b.replace(FIX_1, '| open | - | - |'), {}, /finding 1: a must-fix finding is still open/],
  ['a should-fix still open', (b) => b.replace(`| fixed | ${short(C3)} | tests/ui.test.mjs :: the page shows it |`, '| open | - | - |'), {}, /finding 2: a should-fix finding is still open/],
  ['a minor open on a bug-fix pull request', (b) => b.replace('| filed #12 | - | - |', '| open | - | - |').replace('Open issues: #12', 'Open issues: none'), { title: '(fix) A bug' }, /finding 3: a minor finding is still open, and a bug-fix pull request fixes every finding/],
  ['a head that is not a commit of the pull request', (b) => b, { prCommits: [C1, C2] }, /the head 3333333 is not among the pull request's commits/],
];

test('Reviews record: each citation that does not match GitHub, or is the wrong kind, fails the check', async () => {
  for (const [name, edit, opts, expected] of VERIFY_CASES) {
    const body = edit(GOOD);
    const { compareBaseOff, title, ...overrides } = opts;
    const gh = fakeGitHub(overrides);
    if (compareBaseOff) {
      const original = gh.compare.bind(gh);
      gh.compare = async (from, to) => (from === BASE ? { status: 'diverged', commits: [] } : original(from, to));
    }
    const { problems } = await check(body, gh, title);
    assert.ok(problems.some((p) => expected.test(p)), `${name}: expected ${expected}, got ${JSON.stringify(problems)}`);
  }
});

test('Reviews record: on a standard pull request a minor left open, or a must-fix filed, is a note and not a failure', async () => {
  let result = await check(GOOD.replace('| filed #12 | - | - |', '| open | - | - |').replace('Open issues: #12', 'Open issues: none'));
  assert.deepEqual(result.problems, []);
  assert.match(result.notes.join('\n'), /finding 3: a minor finding is still open/);
  result = await check(GOOD.replace(FIX_1, '| filed #12 | - | - |'));
  assert.deepEqual(result.problems, []);
  assert.match(result.notes.join('\n'), /a must-fix finding was filed as #12 instead of fixed here; only the maintainer can decide that/);
  result = await check(GOOD.replace('Open issues: #12', 'Open issues: none'), fakeGitHub({ issues: { 12: { number: 12, state: 'closed' } } }));
  assert.deepEqual(result.problems, [], 'a filed issue that is already closed need not be listed');
  result = await check(GOOD, fakeGitHub(), '(security) A hole');
  assert.match(result.notes.join('\n'), /a minor finding was filed as #12/, 'on a bug-fix pull request even a filed minor is named');
});

test('Reviews record: the head CI is judged per workflow file and per app, newest run first, leaving this check out', () => {
  const judge = (runs, checks = []) => judgeHeadCi(runs, checks, C3);
  const green = [run(1, CI_WORKFLOW, C3), run(2, CHECK_MESSAGES, C3)];
  assert.deepEqual(judge(green), { problems: [], done: true });
  assert.deepEqual(judge([...green, run(3, SELF_WORKFLOW, C3, null, 'pull_request_target', 'in_progress')]).problems, [], 'this check is left out');
  assert.deepEqual(judge([run(0, CI_WORKFLOW, C3, 'failure'), ...green]).problems, [], 'a newer run replaces an older failure');
  assert.match(judge([...green, run(9, CI_WORKFLOW, C3, 'failure')]).problems.join(), /ci\.yml concluded failure/, 'a newer failure counts');
  let r = judge([run(2, CHECK_MESSAGES, C3), run(4, '.github/workflows/evil.yml', C3)]);
  assert.match(r.problems.join(), /ci\.yml has not run/, 'another workflow cannot stand in for the build, whatever its jobs are named');
  assert.equal(r.done, false);
  r = judge([run(1, CI_WORKFLOW, C3, null, 'pull_request', 'in_progress'), run(2, CHECK_MESSAGES, C3)]);
  assert.match(r.problems.join(), /ci\.yml has not finished \(in_progress\)/);
  assert.equal(r.done, false);
  assert.match(judge([run(1, CI_WORKFLOW, C3, 'success', 'push'), run(2, CHECK_MESSAGES, C3)]).problems.join(), /a push run, not the pull request's/);
  assert.match(judge([run(1, `${CI_WORKFLOW}@refs/heads/x`, C3, 'cancelled'), run(2, CHECK_MESSAGES, C3)]).problems.join(), /ci\.yml concluded cancelled/, 'a ref after the path is dropped');
  const codeql = (id, conclusion) => ({ id, name: 'CodeQL', app: { slug: 'github-advanced-security' }, status: 'completed', conclusion });
  assert.match(judge(green, [codeql(1, 'success'), codeql(2, 'failure')]).problems.join(), /github-advanced-security\/CodeQL concluded failure/);
  const actionsJob = { id: 5, name: 'x', app: { slug: 'github-actions' }, status: 'in_progress' };
  assert.deepEqual(judge(green, [codeql(2, 'success'), codeql(1, 'failure'), actionsJob]).problems, [], 'Actions check runs are judged by their workflow');
  assert.deepEqual(EXPECTED_WORKFLOWS, [CI_WORKFLOW, CHECK_MESSAGES]);
});

test('Reviews record: the check waits for the head CI only when the record holds, and gives up at the deadline', async () => {
  let waited = 0;
  const waitForCi = async () => {
    waited += 1;
  };
  const good = extractReviews(GOOD).text;
  await verifyReviews(parseReviews(good), pr, fakeGitHub(), { waitForCi });
  assert.equal(waited, 1, 'a record that holds waits for the head CI');
  await verifyReviews(parseReviews(good.replace('run 103', 'run 999')), pr, fakeGitHub(), { waitForCi });
  await verifyReviews(parseReviews(good.replace('Open issues: #12', '')), pr, fakeGitHub(), { waitForCi });
  assert.equal(waited, 1, 'a record with a problem, from GitHub or from the format, does not wait');

  // The waiter looks again after each sleep until the CI is done, with fresh answers each time.
  let clock = 0;
  const sleeps = [];
  const opts = {
    now: () => clock,
    sleep: async (ms) => {
      sleeps.push(ms);
      clock += ms;
    },
    everyMs: 1000,
  };
  const sequence = [[run(1, CI_WORKFLOW, C3, null, 'pull_request', 'in_progress')], [run(1, CI_WORKFLOW, C3), run(2, CHECK_MESSAGES, C3)]];
  const gh = fakeGitHub();
  gh.workflowRuns = async () => sequence[Math.min(gh.forgot - 1, sequence.length - 1)];
  gh.checkRuns = async () => [];
  assert.equal(await ciWaiter(gh, C3, 10, opts)(), true);
  assert.deepEqual(sleeps, [1000]);
  assert.equal(gh.forgot, 2, 'each look drops the cached CI answers');
  const stuck = fakeGitHub();
  stuck.workflowRuns = async () => [run(1, CI_WORKFLOW, C3, null, 'pull_request', 'queued')];
  clock = 0;
  sleeps.length = 0;
  assert.equal(await ciWaiter(stuck, C3, 0.05, opts)(), false, 'it stops at the deadline');
  assert.equal(sleeps.length, 3);
  sleeps.length = 0;
  assert.equal(await ciWaiter(stuck, C3, 0, opts)(), false, 'a zero wait looks once');
  assert.equal(sleeps.length, 0);
});

test('Reviews record: test names are matched as test definitions, not anywhere in the file', () => {
  assert.ok(definesTest('a.rs', '#[test]\nfn the_test() {}', 'the_test'));
  assert.ok(definesTest('a.rs', '#[tokio::test]\n#[ignore]\n// slow\npub async fn the_test() {}', 'the_test'));
  assert.ok(definesTest('a.rs', '#[test]\nfn generic<T>() {}', 'generic'));
  assert.ok(!definesTest('a.rs', 'fn the_test() {}', 'the_test'), 'a function without #[test] is not a test');
  assert.ok(!definesTest('a.rs', '#[test]\nfn other() {}\nfn the_test() {}', 'the_test'));
  assert.ok(!definesTest('a.rs', '// the_test\n#[test]\nfn the_test_two() {}', 'the_test'));
  assert.ok(definesTest('a.test.mjs', "test('it works (twice)', () => {})", 'it works (twice)'));
  assert.ok(definesTest('a.test.mjs', 'it(`backticks`, () => {})', 'backticks'));
  assert.ok(!definesTest('a.test.mjs', "// it works\ntest('it works too', () => {})", 'it works'));
  assert.ok(!definesTest('a.rs', '// #[test]\n// fn the_test() {}', 'the_test'), 'a commented-out Rust test is not a test');
  assert.ok(!definesTest('a.rs', '/* #[test]\nfn the_test() {} /* nested */ */', 'the_test'), 'nor one in a block comment');
  assert.ok(!definesTest('a.rs', 'let s = "#[test]"; fn the_test() {}', 'the_test'), 'nor an attribute inside a string');
  assert.ok(definesTest('a.rs', "let q = '\"';\n#[test]\nfn the_test() {}", 'the_test'), 'a quote character does not open a string');
  assert.ok(!definesTest('a.test.mjs', "// test('it works', () => {})", 'it works'), 'a commented-out script test is not a test');
  assert.ok(!definesTest('a.test.mjs', "/*\ntest('it works', () => {})\n*/", 'it works'));
  assert.ok(definesTest('a.test.mjs', "const u = 'http://x';\ntest('it works', () => {})", 'it works'), 'a // inside a string is not a comment');
  assert.ok(!definesTest('notes.md', 'some name', 'some name'), 'only test files hold tests');
  assert.ok(!definesTest('a.rs', 'let s = r#"\n#[test]\nfn the_test() {}\n"#;', 'the_test'), 'nor one inside a raw string');
  assert.ok(!definesTest('a.rs', 'let s = br"\n#[test]\nfn the_test() {}\n";', 'the_test'), 'nor one inside a raw byte string');
  assert.ok(!definesTest('a.rs', 'let s = "\n#[test]\nfn the_test() {}\n";', 'the_test'), 'nor one inside a string across lines');
  assert.ok(definesTest('a.rs', 'let s = r"x\\";\n#[test]\nfn the_test() {}', 'the_test'), 'a raw string ends at its quote, backslash or not');
  assert.ok(definesTest('a.rs', "fn f<'a>(x: &'a str) {}\n#[test]\nfn the_test() {}", 'the_test'), 'a lifetime is not a character');
  let started = Date.now();
  definesTest('a.rs', `${'#[test]\n'.repeat(20000)}${'fn the_test(); '.repeat(20000)}`, 'the_test');
  assert.ok(Date.now() - started < 2000, 'a long file is read in linear time');
  started = Date.now();
  const rising = Array.from({ length: 1500 }, (_, n) => `${'`'.repeat(n + 1)} a `).join('');
  checkDescription(rising);
  assert.ok(Date.now() - started < 3000, 'unmatched backtick runs of rising length are read in linear time by the line reader');
  started = Date.now();
  checkRendered('<h2 dir="auto">Reviews</h2>', `## Reviews\n\n${rising.slice(0, 200000)}\n`);
  assert.ok(Date.now() - started < 3000, 'and when the section is compared with GitHub\'s rendering');
  started = Date.now();
  const many = `${'`a` '.repeat(30000)}${'`'.repeat(3)} ${'x'.repeat(100000)}`;
  checkDescription(many);
  assert.ok(Date.now() - started < 2000, 'a long description with many code spans is read in linear time');
});

test('Reviews record: the snapshot comes from the event, hashes exactly, and cannot be closed by the text', () => {
  const { text: section, raw } = extractReviews(GOOD);
  const { sha256, fence } = snapshot(raw);
  const hash = (t) => crypto.createHash('sha256').update(Buffer.from(t, 'utf8')).digest('hex');
  assert.equal(sha256, hash(raw));
  assert.equal(fence, '```', 'one backtick longer than the longest run in the text, and at least three');
  assert.equal(snapshot('a ```` b').fence, '`````');
  const before = GOOD.replace('No findings.', 'No findings at all.');
  const out = snapshotEvent({ action: 'edited', pull_request: { number: 7, body: GOOD, head: { sha: C3 } }, changes: { body: { from: before } } });
  assert.ok(out.includes(`Description SHA-256: \`${hash(GOOD)}\``));
  assert.ok(out.includes(`Reviews section SHA-256: \`${sha256}\` as written, \`${hash(section)}\` as checked`));
  assert.ok(out.includes(`${fence}text\n${raw.slice(0, -1)}\n${fence}`), 'the snapshot holds the section as written, comments included');
  assert.ok(raw.includes('<!-- A comment'));
  assert.ok(out.includes(`replaced a description with SHA-256 \`${hash(before)}\`, whose Reviews section had SHA-256 \`${hash(extractReviews(before).raw)}\``));
  assert.match(snapshotEvent({ action: 'opened', pull_request: { number: 7, body: null, head: { sha: 'x; y' } } }), /has no `## Reviews` section/);
  assert.ok(!snapshotEvent({ action: 'opened\n::error::x', pull_request: { number: 7, body: '', head: { sha: C3 } } }).includes('::error'), 'event fields are cleaned');

  const rep = report({ pr, section, problems: ['a `` problem ```` here'], notes: [] });
  assert.match(rep, /FAIL: 1 problem/);
  assert.ok(rep.includes(`SHA-256 as checked: \`${hash(section)}\``));
  assert.ok(rep.includes('`````\n- a `` problem ```` here\n`````'), 'problems sit in a fence longer than anything in them');
  assert.match(report({ pr, section: null, problems: ['x'], notes: [] }), /has no `## Reviews` section/);
});

test('Reviews record: untrusted text prints with workflow commands switched off around it', () => {
  const out = [];
  printSafely('::error::injected', { write: (s) => out.push(s), actions: true, token: 'tok' });
  assert.deepEqual(out, ['::stop-commands::tok\n', '::error::injected\n', '::tok::\n']);
  out.length = 0;
  printSafely('plain', { write: (s) => out.push(s), actions: false });
  assert.deepEqual(out, ['plain\n']);
});

test('Reviews record: the REST client only GETs, encodes every path part, reads only files, and keeps to a budget', async () => {
  const seen = [];
  const answers = {
    'contents/dir/a%20b.rs': { type: 'file', encoding: 'base64', content: Buffer.from('one\ntwo\n').toString('base64') },
    'contents/src?': [{ name: 'lib.rs' }],
    'contents/link': { type: 'symlink', target: '../x' },
    'contents/big.rs': { type: 'file', encoding: 'none', content: '' },
  };
  const fetchImpl = async (url, init) => {
    seen.push({ url, init });
    if (url.includes('/issues/404')) return { status: 404, ok: false };
    if (init.headers.Accept === 'application/vnd.github.raw') return { status: 200, ok: true, text: async () => 'raw text' };
    const key = Object.keys(answers).find((k) => url.includes(k));
    return { status: 200, ok: true, json: async () => answers[key] ?? { sha: C1, check_runs: [], workflow_runs: [], commits: [], status: 'ahead' } };
  };
  const gh = makeGitHub({ token: 't0k', repo: 'o/r', fetchImpl });
  assert.equal(await gh.fileAt('dir/a b.rs', C3), 'one\ntwo\n');
  assert.ok(seen[0].url.endsWith(`/repos/o/r/contents/dir/a%20b.rs?ref=${C3}`), 'files come from the contents API at the SHA, never code search');
  assert.equal(await gh.fileAt('src', C3), null, 'a directory is not a file');
  assert.equal(await gh.fileAt('link', C3), null, 'a link is not a file');
  assert.equal(await gh.fileAt('big.rs', C3), 'raw text', 'a file over 1 MB is read raw');
  assert.equal(await gh.fileAt('../etc/passwd', C3), null);
  assert.equal(await gh.fileAt('a/./b.rs', C3), null);
  assert.equal(await gh.fileAt('a.rs', 'main'), null, 'only a full SHA, never a branch name');
  assert.equal(await gh.commit('main'), null);
  assert.equal(await gh.run('1; rm -rf /'), null);
  assert.equal(await gh.issue(404), null, '404 is "does not exist"');
  const count = seen.length;
  await gh.fileAt('dir/a b.rs', C3);
  await gh.fileAt('big.rs', C3);
  assert.equal(seen.length, count, 'answers are cached');
  assert.ok(seen.every((s) => s.init.method === 'GET' && !s.url.includes('/search/')));

  const calls = gh.calls;
  await gh.workflowRuns(C3);
  await gh.checkRuns(C3);
  assert.equal(gh.calls, calls, 'looking at CI while waiting is not counted against the budget');
  const before = seen.length;
  gh.forgetCi();
  await gh.workflowRuns(C3);
  assert.equal(seen.length, before + 1, 'after forgetCi the CI answers are fetched again');

  assert.throws(() => makeGitHub({ token: 't', repo: 'not a repo' }));
  const failing = makeGitHub({ token: 't', repo: 'o/r', fetchImpl: async () => ({ status: 500, ok: false }) });
  await assert.rejects(() => failing.issue(1), /GitHub answered 500/, 'an API failure fails the check, it does not pass it');
  const busy = makeGitHub({ token: 't', repo: 'o/r', fetchImpl: async () => ({ status: 200, ok: true, json: async () => ({}) }) });
  for (let n = 1; n <= LIMITS.apiCalls; n += 1) await busy.issue(n);
  await assert.rejects(() => busy.issue(LIMITS.apiCalls + 1), /more than 800 API calls/);
});

test('Reviews record: the workflow runs from the base branch with a read-only token and never runs pull request code', () => {
  const wf = fs.readFileSync('.github/workflows/verify-reviews.yml', 'utf8');
  assert.match(wf, /^on:\r?\n(?: {2}#.*\r?\n)*  pull_request_target:\r?\n    branches: \[main\]\r?\n    types: \[opened, edited, synchronize, reopened\]\r?$/m);
  assert.doesNotMatch(wf, /^\s+pull_request:/m, "never the pull_request event, which runs the branch's own copy");
  const perms = wf.match(/^permissions:\r?\n((?: {2}.+\r?\n)+)/m)[1];
  for (const line of perms.trim().split(/\r?\n/)) assert.match(line.trim(), /^[a-z-]+: read$/, `read-only: ${line.trim()}`);
  assert.doesNotMatch(wf, /write/);
  assert.equal([...wf.matchAll(/ref: \$\{\{ github\.event\.pull_request\.base\.sha \}\}/g)].length, 2, 'both jobs check out the base commit');
  assert.equal([...wf.matchAll(/persist-credentials: false/g)].length, 2);
  assert.doesNotMatch(wf, /head\.sha|head\.ref|head_ref|refs\/pull|merge_commit/, "never the pull request's code");
  assert.doesNotMatch(wf, /run:.*\$\{\{/, 'no expression in a run line');
  assert.doesNotMatch(wf, /npm (ci|install)|cargo|npx/, 'builds and installs nothing');
  const uses = [...new Set([...wf.matchAll(/uses: (\S+)/g)].map((m) => m[1]))];
  assert.deepEqual(uses, ['actions/checkout@v7', 'actions/setup-node@v7'], 'no action the other workflows do not already use');
  const jobs = wf.split(/^ {2}(?=[a-z-]+:\r?$)/m).slice(1);
  assert.equal(jobs.length, 2);
  const [snapshotJob, verifyJob] = jobs;
  assert.match(snapshotJob, /^snapshot-reviews:/);
  assert.doesNotMatch(snapshotJob, /concurrency|GITHUB_TOKEN/, 'the snapshot job is never cancelled by a newer run and makes no API call');
  assert.match(snapshotJob, /run: node scripts\/verify-reviews\.mjs --snapshot\r?$/m);
  assert.match(verifyJob, /^verify-reviews:/, 'the check is named verify-reviews');
  assert.match(verifyJob, /cancel-in-progress: true/);
  assert.match(verifyJob, /run: node scripts\/verify-reviews\.mjs\r?$/m);
  assert.equal(SELF_WORKFLOW, '.github/workflows/verify-reviews.yml', 'the head CI leaves out this file');

  const script = fs.readFileSync('scripts/verify-reviews.mjs', 'utf8');
  assert.doesNotMatch(script, /child_process|\beval\(|new Function|import\(/, 'the script runs nothing and evaluates nothing');
  assert.doesNotMatch(script, /'(POST|PUT|PATCH|DELETE)'/, 'the client sends GET only');
  assert.match(script, /::stop-commands::/, 'workflow commands are off while untrusted text prints');
  assert.deepEqual(FINDING_COLUMNS, ['#', 'Severity', 'Finding', 'Where', 'Status', 'Fix', 'Test']);
});

test('Reviews record: the format document, the review skill and the agent rules point at the check', () => {
  const doc = fs.readFileSync('documentation/REVIEWS_RECORD.md', 'utf8');
  for (const part of ['| # | Severity | Finding | Where | Status | Fix | Test |', 'Open issues:', 'pull_request_target', 'not a required status check', 'cannot check', 'snapshot-reviews']) {
    assert.ok(doc.includes(part), `REVIEWS_RECORD.md has: ${part}`);
  }
  // The example in the document has no format or rendering problem.
  const example = doc.match(/````markdown\r?\n([\s\S]*?)````/)[1];
  assert.deepEqual(checkDescription(example), []);
  assert.deepEqual(parseReviews(extractReviews(example).text).problems, []);
  for (const file of ['AGENTS.md', '.claude/skills/review-pr/SKILL.md', '.github/pull_request_template.md']) {
    assert.match(fs.readFileSync(file, 'utf8'), /REVIEWS_RECORD\.md/, `${file} points at the format`);
  }
  assert.match(fs.readFileSync('AGENTS.md', 'utf8'), /verify-reviews\.yml/);
});
