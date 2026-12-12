import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';

import {
  FINDING_COLUMNS,
  SELF_CHECK,
  checkPullRequest,
  definesTest,
  extractReviews,
  latestPerName,
  makeGitHub,
  parseReviews,
  report,
  snapshot,
  splitRow,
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

/** A stand-in for the GitHub API (the interface of makeGitHub), with every answer editable per test. */
function fakeGitHub(overrides = {}) {
  const files = {
    [`${C1}:src/lib.rs`]: 'line 1\nline 2\nline 3\n',
    [`${C3}:src/lib.rs`]: 'line 1\nline 2\nline 3\nline 4\n',
    [`${C3}:tests/unit.rs`]: 'fn helper() {}\n#[test]\nfn the_fix_holds() {}\n',
    [`${C3}:tests/ui.test.mjs`]: "test('the page shows it', () => {});\n",
  };
  const runs = {
    101: { id: 101, head_sha: C1, status: 'completed', conclusion: 'success' },
    103: { id: 103, head_sha: C3, status: 'completed', conclusion: 'success' },
    104: { id: 104, head_sha: C3, status: 'completed', conclusion: 'failure' },
  };
  const issues = { 12: { number: 12 }, 13: { number: 13, pull_request: {} } };
  const checks = {
    [C3]: [
      { id: 1, name: 'verify-atomic-commit-and-tests', status: 'completed', conclusion: 'success' },
      { id: 2, name: 'check-messages', status: 'completed', conclusion: 'cancelled' },
      { id: 3, name: 'check-messages', status: 'completed', conclusion: 'success' },
      { id: 4, name: SELF_CHECK, status: 'in_progress', conclusion: null },
    ],
  };
  const o = { runs, issues, checks, prCommits: [C1, C2, C3], ...overrides, files: { ...files, ...overrides.extraFiles } };
  const resolve = (sha) => LINE.find((c) => c.startsWith(sha)) ?? null;
  return {
    calls: [],
    async pull() {
      return { number: 7, head: { sha: C3 }, body: o.body ?? '' };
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
      this.calls.push(['fileAt', path, sha]);
      return o.files[`${sha}:${path}`] ?? null;
    },
    async run(id) {
      return o.runs[id] ?? null;
    },
    async checkRuns(sha) {
      return o.checks[sha] ?? [];
    },
    async issue(n) {
      return o.issues[n] ?? null;
    },
    forgetCheckRuns() {},
  };
}

const GOOD = `## What this changes

Words. A heading inside a fence is not the end of the section:

## Reviews

### Round 1 (fresh session)

Prose here is allowed.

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

\`\`\`
## Not a heading, it is in a fence
| not | a | table |
\`\`\`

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

const pr = { number: 7, headSha: C3 };

async function check(body, gh = fakeGitHub()) {
  const { text } = extractReviews(body);
  const parsed = parseReviews(text);
  const verified = await verifyReviews(parsed, pr, gh);
  return { parse: parsed.problems, problems: [...parsed.problems, ...verified.problems], notes: verified.notes, parsed };
}

test('Reviews record: a record that matches GitHub passes, and the parser reads every cell', async () => {
  const { problems, notes, parsed } = await check(GOOD);
  assert.deepEqual(problems, []);
  assert.deepEqual(notes, []);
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

test('Reviews record: the section is cut exactly, ignores fenced headings, and keeps CRLF bytes', () => {
  const { text, count } = extractReviews(GOOD);
  assert.equal(count, 1);
  assert.ok(text.startsWith('## Reviews\n'));
  assert.ok(text.includes('## Not a heading, it is in a fence'), 'a fenced "##" line does not end the section');
  assert.ok(text.endsWith('Open issues: #12\n\n'), 'the section ends at the next level-two heading');
  assert.ok(!text.includes('Checklist'));
  const crlf = GOOD.replace(/\n/g, '\r\n');
  const cut = extractReviews(crlf).text;
  assert.equal(cut, text.replace(/\n/g, '\r\n'), 'CRLF is kept byte for byte, so the hash is of what GitHub holds');
  assert.deepEqual(parseReviews(cut).problems, [], 'CRLF parses the same');
  assert.deepEqual(extractReviews('no section'), { text: null, count: 0 });
  assert.equal(extractReviews(`${GOOD}\n## Reviews\n`).count, 2);
  assert.deepEqual(splitRow('| a | b \\| c | `d` |'), ['a', 'b | c', '`d`']);
});

// Each format mistake fails, with a message that names it. Every row edits the good record once.
const FORMAT_CASES = [
  ['no section', (b) => b.replace('## Reviews', '## Review'), /no "## Reviews" section/],
  ['two sections', (b) => b.replace('## Checklist', '## Reviews'), /more than one "## Reviews" section/],
  ['rounds out of order', (b) => b.replace('### Round 2', '### Round 3'), /expected Round 2, found Round 3/],
  ['a round without a heading number', (b) => b.replace('### Round 2', '### Second round'), /unexpected heading/],
  ['a missing field', (b) => b.replace(/\| Date \| 2026-12-12 \|\n/, ''), /Round 1: .*no Date row/],
  ['an unknown field', (b) => b.replace('| Date | 2026-12-12 |', '| Day | 2026-12-12 |'), /unknown field "Day"/],
  ['a field given twice', (b) => b.replace('| Date | 2026-12-12 |', '| Date | 2026-12-12 |\n| Date | 2026-12-13 |'), /field "Date" given twice/],
  ['a bad date', (b) => b.replace('| Date | 2026-12-12 |', '| Date | 2026-02-30 |'), /Date must be YYYY-MM-DD/],
  ['a reviewer that is not a session id', (b) => b.replace('`cse_01AbCdEfGhIj`', 'fresh session'), /Reviewer must be/],
  ['a range that is not a range', (b) => b.replace(`\`${short(BASE)}..${short(C1)}\``, `\`${short(C1)}\``), /Commits must be a range/],
  ['a CI cell without a run', (b) => b.replace('run 101 on', 'green on'), /CI must read "run <id> on <sha>"/],
  ['an unknown severity', (b) => b.replace('| 1 | must-fix |', '| 1 | blocker |'), /severity must be one of/],
  ['an unknown status', (b) => b.replace('| fixed | `2', '| done | `2'), /Status must be/],
  ['filed without an issue', (b) => b.replace('filed #12', 'filed'), /a filed finding names its issue/],
  ['an issue on a fixed row', (b) => b.replace(`| fixed | \`${short(C2)}\``, `| fixed #12 | \`${short(C2)}\``), /only a filed finding names an issue/],
  ['fixed without a commit', (b) => b.replace(`| fixed | \`${short(C2)}\``, '| fixed | - '), /names its fix commit/],
  ['fixed without a test', (b) => b.replace('`tests/unit.rs :: the_fix_holds`', '-'), /names its test/],
  ['a commit on a row not fixed', (b) => b.replace('| filed #12 | - |', `| filed #12 | ${short(C2)} |`), /only a fixed finding names a fix commit/],
  ['a test on a row not fixed', (b) => b.replace('filed #12 | - | - |', 'filed #12 | - | tests/unit.rs |'), /only a fixed finding names a test/],
  ['a Where that is not path:line', (b) => b.replace('`src/lib.rs:2-3`', '`src/lib.rs`'), /Where must be/],
  ['a Where that climbs out', (b) => b.replace('`src/lib.rs:2-3`', '`../x.rs:2`'), /Where must be/],
  ['a backwards line span', (b) => b.replace('`src/lib.rs:2-3`', '`src/lib.rs:3-2`'), /Where must be/],
  ['findings out of order', (b) => b.replace('| 2 | should-fix |', '| 4 | should-fix |'), /expected 2, found "4"/],
  ['a short row', (b) => b.replace('| 3 | minor | Later | - | filed #12 | - | - |', '| 3 | minor | Later |'), /needs 7 cells/],
  ['an unknown table', (b) => b.replace('| # | Severity | Finding | Where | Status | Fix | Test |', '| # | Severity | Finding |'), /unknown table/],
  ['a table without a separator', (b) => b.replace('|---|---|\n| Reviewer | session_', '| Reviewer | session_'), /header row and a separator row/],
  ['no findings and no table', (b) => b.replace('No findings.', ''), /Round 2: a round lists its findings/],
  ['no findings and a table', (b) => b.replace('Prose here is allowed.', 'No findings.'), /says "No findings." but lists findings/],
  ['no Open issues line', (b) => b.replace('Open issues: #12', ''), /ends with an "Open issues:" line/],
  ['an Open issues line that is not a list', (b) => b.replace('Open issues: #12', 'Open issues: twelve'), /lists issue numbers/],
  ['an Open issues line before a round', (b) => b.replace('### Round 2', 'Open issues: none\n\n### Round 2'), /comes after the last round/],
];

test('Reviews record: every format mistake fails closed, with a message that names it', async () => {
  for (const [name, edit, expected] of FORMAT_CASES) {
    const body = edit(GOOD);
    assert.notEqual(body, GOOD, `${name}: the edit applies`);
    const result = await checkPullRequest({ gh: fakeGitHub({ body }), number: 7 });
    assert.ok(result.problems.some((p) => expected.test(p)), `${name}: expected ${expected}, got ${JSON.stringify(result.problems)}`);
  }
});

// Each rule the check enforces against GitHub, one invented or broken citation at a time.
const VERIFY_CASES = [
  ['an invented SHA as a range end', (b) => b.replace(`${short(C1)}..${C3}`, `${short(C1)}..deadbee`), {}, /Round 2 Commits: deadbee is not a commit of this pull request/],
  ['an invented fix commit', (b) => b.replace(`| fixed | \`${short(C2)}\``, '| fixed | `deadbee`'), {}, /finding 1 Fix: deadbee is not a commit of this pull request/],
  ['an invented SHA for a CI run', (b) => b.replace(`run 103 on ${short(C3)}`, 'run 103 on deadbee'), {}, /Round 2 CI: deadbee is not a commit of this pull request/],
  ['a range start that does not exist', (b) => b.replace(`${short(BASE)}..`, 'cafef00..'), {}, /cafef00 is not a commit in this repository/],
  ['a range start the head does not descend from', (b) => b, { compareBaseOff: true }, /is not a commit of this pull request or a base it starts from/],
  ['a backwards range', (b) => b.replace(`${short(C1)}..${C3}`, `${C3}..${short(C1)}`), {}, /is not a range/],
  ['a commit no round covers', (b) => b.replace(`${short(C1)}..${C3}`, `${short(C2)}..${C3}`), {}, /no round covers 1 commit\(s\) of this pull request: 2222222/],
  ['a CI run that does not exist', (b) => b.replace('run 103 on', 'run 999 on'), {}, /run 999 does not exist/],
  ['a CI run on another SHA', (b) => b.replace(`run 103 on ${short(C3)}`, `run 101 on ${short(C3)}`), {}, /run 101 ran on 1111111, not 3333333/],
  ['a CI run that failed', (b) => b.replace('run 103 on', 'run 104 on'), {}, /run 104 did not succeed \(completed, failure\)/],
  ['a CI run not on the round\'s last commit', (b) => b.replace(`| ${short(C1)}..${C3} |`, `| ${short(C1)}..${short(C2)} |`), { extraRound: true }, /the round's last commit is 2222222/],
  ['the head CI failed', (b) => b, { headCheck: { id: 9, name: 'check-messages', status: 'completed', conclusion: 'failure' } }, /"check-messages" concluded failure/],
  ['the head CI still running', (b) => b, { headCheck: { id: 9, name: 'verify-atomic-commit-and-tests', status: 'in_progress', conclusion: null } }, /has not finished \(in_progress\)/],
  ['no CI on the head', (b) => b, { noChecks: true }, /no CI has run on the head/],
  ['a Where file that does not exist', (b) => b.replace('`src/lib.rs:2-3`', '`src/gone.rs:2`'), {}, /src\/gone\.rs does not exist at 1111111/],
  ['a Where line past the end', (b) => b.replace('`src/lib.rs:2-3`', '`src/lib.rs:2-4`'), {}, /has 3 lines at 1111111, so line 4 does not exist/],
  ['a test file missing at the head', (b) => b.replace('tests/unit.rs :: the_fix_holds', 'tests/gone.rs :: the_fix_holds'), {}, /test file tests\/gone\.rs does not exist at the head/],
  ['a test name the file does not define', (b) => b.replace(':: the_fix_holds', ':: the_fix_hold'), {}, /defines no test "the_fix_hold"/],
  ['a Rust name that is only mentioned', (b) => b.replace(':: the_fix_holds', ':: helper_two'), { files: { [`${C3}:tests/unit.rs`]: '// helper_two is gone\nfn the_fix_holds() {}\n' } }, /defines no test "helper_two"/],
  ['an issue that does not exist', (b) => b.replace('filed #12', 'filed #99'), {}, /issue #99 does not exist/],
  ['a pull request cited as an issue', (b) => b.replace('Open issues: #12', 'Open issues: #12, #13'), {}, /#13 is a pull request, not an issue/],
  ['a must-fix still open', (b) => b.replace(`| fixed | \`${short(C2)}\` | \`tests/unit.rs :: the_fix_holds\` |`, '| open | - | - |'), {}, /finding 1: a must-fix finding is still open/],
  ['a should-fix still open', (b) => b.replace(`| fixed | ${short(C3)} | tests/ui.test.mjs :: the page shows it |`, '| open | - | - |'), {}, /finding 2: a should-fix finding is still open/],
];

test('Reviews record: each citation that does not match GitHub fails the check', async () => {
  for (const [name, edit, opts, expected] of VERIFY_CASES) {
    let body = edit(GOOD);
    const overrides = {};
    if (opts.headCheck) overrides.checks = { [C3]: [...(await fakeGitHub().checkRuns(C3)), opts.headCheck] };
    if (opts.noChecks) overrides.checks = {};
    if (opts.files) overrides.extraFiles = opts.files;
    if (opts.extraRound) body = body.replace('Open issues: #12', `### Round 3\n| Field | Value |\n|---|---|\n| Reviewer | cse_01AbCdEfGhIj |\n| Date | 2026-12-12 |\n| Commits | ${short(C2)}..${short(C3)} |\n| CI | run 103 on ${short(C3)} |\n\nNo findings.\n\nOpen issues: #12`);
    const gh = fakeGitHub(overrides);
    if (opts.compareBaseOff) {
      const original = gh.compare.bind(gh);
      gh.compare = async (from, to) => (from === BASE ? { status: 'diverged', commits: [] } : original(from, to));
    }
    const { problems } = await check(body, gh);
    assert.ok(problems.some((p) => expected.test(p)), `${name}: expected ${expected}, got ${JSON.stringify(problems)}`);
  }
});

test('Reviews record: a minor finding left open, or a must-fix filed instead of fixed, is a note and not a failure', async () => {
  const minorOpen = GOOD.replace('| 3 | minor | Later | - | filed #12 | - | - |', '| 3 | minor | Later | - | open | - | - |');
  let result = await check(minorOpen);
  assert.deepEqual(result.problems, []);
  assert.match(result.notes.join('\n'), /finding 3: a minor finding is still open/);
  const mustFiled = GOOD.replace(`| fixed | \`${short(C2)}\` | \`tests/unit.rs :: the_fix_holds\` |`, '| filed #12 | - | - |');
  result = await check(mustFiled);
  assert.deepEqual(result.problems, []);
  assert.match(result.notes.join('\n'), /a must-fix finding was filed as #12 instead of fixed here; only the maintainer can decide that/);
});

test('Reviews record: the head CI is judged by the newest run of each name, leaving this check out, and waited for only when the record holds', async () => {
  const runs = latestPerName((await fakeGitHub().checkRuns(C3)));
  assert.deepEqual(runs.map((r) => [r.name, r.conclusion]).sort(), [['check-messages', 'success'], ['verify-atomic-commit-and-tests', 'success']]);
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
});

test('Reviews record: test names are matched as definitions, not anywhere in the file', () => {
  assert.ok(definesTest('a.rs', 'fn first() {}\nasync fn the_test() {}', 'the_test'));
  assert.ok(definesTest('a.rs', 'fn generic<T>() {}', 'generic'));
  assert.ok(!definesTest('a.rs', '// the_test\nfn the_test_two() {}', 'the_test'));
  assert.ok(definesTest('a.test.mjs', "test('it works (twice)', () => {})", 'it works (twice)'));
  assert.ok(definesTest('a.test.mjs', 'test(`backticks`, () => {})', 'backticks'));
  assert.ok(!definesTest('a.test.mjs', "// it works\ntest('it works too', () => {})", 'it works'));
  assert.ok(definesTest('notes.md', 'some name', 'some name'));
});

test('Reviews record: the snapshot hashes the exact section and its fence cannot be closed by the text', () => {
  const section = extractReviews(GOOD).text;
  const { sha256, fence } = snapshot(section);
  assert.equal(sha256, crypto.createHash('sha256').update(Buffer.from(section, 'utf8')).digest('hex'));
  assert.equal(fence, '````', 'one backtick longer than the longest run in the text');
  const out = report({ pr, section, problems: ['a `` problem ```` here'], notes: [] });
  assert.match(out, /FAIL: 1 problem/);
  assert.ok(out.includes(`SHA-256: \`${sha256}\``));
  assert.ok(out.includes('`````\n- a `` problem ```` here\n`````'), 'problems sit in a fence longer than anything in them');
  assert.ok(out.includes(`${fence}text\n${section.slice(0, -1)}\n${fence}`), 'the snapshot holds the section text');
  assert.ok(!report({ pr, section, problems: [], notes: [] }, { includeText: false }).includes('### Round 1'), 'the verify step repeats only the hash');
  assert.match(report({ pr, section: null, problems: ['x'], notes: [] }), /has no `## Reviews` section/);
});

test('Reviews record: the REST client only GETs, encodes every path part, and refuses unsafe paths and refs', async () => {
  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push({ url, init });
    if (url.includes('/issues/404')) return { status: 404, ok: false };
    return { status: 200, ok: true, json: async () => ({ sha: C1, check_runs: [], commits: [], status: 'ahead' }), text: async () => 'body' };
  };
  const gh = makeGitHub({ token: 't0k', repo: 'o/r', fetchImpl });
  assert.equal(await gh.fileAt('dir/a b.rs', C3), 'body');
  assert.ok(seen[0].url.endsWith(`/repos/o/r/contents/dir/a%20b.rs?ref=${C3}`));
  assert.equal(seen[0].init.headers.Accept, 'application/vnd.github.raw', 'files come from the contents API at the SHA, never code search');
  assert.equal(seen[0].init.method, undefined, 'GET only');
  assert.equal(await gh.fileAt('../etc/passwd', C3), null);
  assert.equal(await gh.fileAt('a.rs', 'main'), null, 'only a full SHA, never a branch name');
  assert.equal(await gh.commit('main'), null);
  assert.equal(await gh.run('1; rm -rf /'), null);
  assert.equal(await gh.issue(404), null, '404 is "does not exist"');
  const count = seen.length;
  await gh.fileAt('dir/a b.rs', C3);
  assert.equal(seen.length, count, 'answers are cached');
  assert.ok(seen.every((s) => !s.url.includes('/search/')));
  assert.throws(() => makeGitHub({ token: 't', repo: 'not a repo' }));
  const failing = makeGitHub({ token: 't', repo: 'o/r', fetchImpl: async () => ({ status: 500, ok: false }) });
  await assert.rejects(() => failing.issue(1), /GitHub answered 500/, 'an API failure fails the check, it does not pass it');
});

test('Reviews record: the workflow runs from the base branch with a read-only token and never runs pull request code', () => {
  const wf = fs.readFileSync('.github/workflows/verify-reviews.yml', 'utf8');
  assert.match(wf, /^on:\r?\n  pull_request_target:\r?\n    types: \[opened, edited, synchronize, reopened\]\r?$/m);
  assert.doesNotMatch(wf, /^\s+pull_request:/m, 'never the pull_request event, which runs the branch\'s own copy');
  const perms = wf.match(/^permissions:\r?\n((?: {2}.+\r?\n)+)/m)[1];
  for (const line of perms.trim().split(/\r?\n/)) assert.match(line.trim(), /^[a-z-]+: read$/, `read-only: ${line.trim()}`);
  assert.doesNotMatch(wf, /write/);
  assert.match(wf, /ref: \$\{\{ github\.event\.pull_request\.base\.sha \}\}/, 'checks out the base commit');
  assert.doesNotMatch(wf, /head\.sha|head\.ref|head_ref|refs\/pull|merge_commit/, 'never the pull request\'s code');
  assert.match(wf, /persist-credentials: false/);
  assert.doesNotMatch(wf, /run:.*\$\{\{/, 'no expression in a run line');
  assert.doesNotMatch(wf, /npm (ci|install)|cargo|npx/, 'builds and installs nothing');
  assert.match(wf, new RegExp(`^  ${SELF_CHECK}:\\r?$`, 'm'), 'the job name is the check the script leaves out of the head CI');
  const uses = [...wf.matchAll(/uses: (\S+)/g)].map((m) => m[1]);
  assert.deepEqual(uses, ['actions/checkout@v7', 'actions/setup-node@v7'], 'no action the other workflows do not already use');
  const steps = wf.split('- name: ').slice(1).map((s) => s.split(/\r?\n/)[0]);
  assert.deepEqual(steps.slice(2), ['Snapshot the Reviews section', 'Verify the Reviews record against GitHub'], 'the snapshot is taken before the wait');

  const script = fs.readFileSync('scripts/verify-reviews.mjs', 'utf8');
  assert.doesNotMatch(script, /child_process|\beval\(|new Function|import\(/, 'the script runs nothing and evaluates nothing');
  assert.match(script, /::stop-commands::/, 'workflow commands are off while untrusted text prints');
  assert.deepEqual(FINDING_COLUMNS, ['#', 'Severity', 'Finding', 'Where', 'Status', 'Fix', 'Test']);
});

test('Reviews record: the format document, the review skill and the agent rules point at the check', () => {
  const doc = fs.readFileSync('documentation/REVIEWS_RECORD.md', 'utf8');
  for (const part of ['| # | Severity | Finding | Where | Status | Fix | Test |', 'Open issues:', 'pull_request_target', 'not a required status check', 'cannot check']) {
    assert.ok(doc.includes(part), `REVIEWS_RECORD.md has: ${part}`);
  }
  // The example in the document parses with no format problem.
  const example = doc.match(/```markdown\r?\n([\s\S]*?)```/)[1];
  assert.deepEqual(parseReviews(extractReviews(example).text).problems, []);
  for (const file of ['AGENTS.md', '.claude/skills/review-pr/SKILL.md', '.github/pull_request_template.md']) {
    assert.match(fs.readFileSync(file, 'utf8'), /REVIEWS_RECORD\.md/, `${file} points at the format`);
  }
  assert.match(fs.readFileSync('AGENTS.md', 'utf8'), /verify-reviews\.yml/);
});
