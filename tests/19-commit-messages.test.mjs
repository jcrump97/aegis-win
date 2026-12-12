import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';

import { ATTRIBUTION_PATTERN, PREFIXES, checkMessage, checkPrBody, checkPrTitle } from '../scripts/check-commit-messages.mjs';

// Commit messages, pull request titles and descriptions: the commit-msg hook and scripts/check-commit-messages.mjs (split from tests/17).

test('Contributor process: CI checks commit messages with the same rules as the commit-msg hook', () => {
  const hook = fs.readFileSync('.githooks/commit-msg', 'utf8');
  assert.equal(hook.match(/\((feat\|[a-z|]+)\)/)[1], PREFIXES.join('|'), 'same prefixes as the hook');
  assert.equal(hook.match(/^ATTRIBUTION_PATTERN='(.+)'$/m)[1], ATTRIBUTION_PATTERN, 'same attribution pattern as the hook');

  assert.deepEqual(checkMessage('(fix) Resolve DNS timeout edge case\n\nBody text.'), []);
  assert.equal(checkMessage('Resolve DNS timeout (fix)').length, 1, 'a trailing tag is refused');
  assert.equal(checkMessage('(feat) Add a thing\n\nCo-Authored-By: Claude <noreply@anthropic.com>').length, 1);
  assert.deepEqual(checkMessage('(feat) Add a thing\n\nCo-Authored-By: Jane Doe <jane@example.com>'), [], 'human co-authors are allowed');
  assert.equal(checkPrBody('Text.\n\nGenerated with [Claude Code](https://claude.com/claude-code)').length, 1);
  assert.deepEqual(checkPrBody(undefined), []);

  // A pull request from a clone without the hooks is still checked.
  const ci = fs.readFileSync('.github/workflows/check-messages.yml', 'utf8');
  assert.match(ci, /node scripts\/check-commit-messages\.mjs/);
  assert.match(ci, /BASE_SHA: \$\{\{ github\.event\.pull_request\.base\.sha \}\}/);
  // Untrusted text reaches the script through the environment, never the command line.
  assert.doesNotMatch(ci, /run:.*\$\{\{/);
});

// The forbidden words are built here so that this file, and the commit and pull request text that
// quote it, never carry a real footer themselves.
const GEN = ['Gener', 'ated with'].join('');
const COA = ['Co-Auth', 'ored-By:'].join('');
const footers = (name) => [`${GEN} ${name}`, `${GEN} [${name} Code](https://example.com)`, `${GEN} ${name.toLowerCase()}`, `${GEN.toUpperCase()} ${name.toUpperCase()}`];

/** The shell hook's verdict (exit status) for a message, in the UTF-8 locale git runs hooks in. */
function hookStatus(message) {
  const file = path.join(os.tmpdir(), `aegis-msg-${process.pid}-${Math.random().toString(36).slice(2)}`);
  fs.writeFileSync(file, message);
  const run = spawnSync('sh', ['.githooks/commit-msg', file], { encoding: 'utf8', env: { ...process.env, LC_ALL: 'en_US.UTF-8' } });
  fs.rmSync(file);
  return run.status;
}

/**
 * The hook's attribution verdict for many lines in one process (issue #103: one hook run per case
 * started about 450 processes, which took 55 s on Windows). It runs the hook's own grep pipeline once
 * over a file with one case per line and returns the 0-based indexes of the lines it refuses. The
 * pipeline is checked against the hook's text, so a change to the hook's check fails here, and the
 * hook may read the message only in its first-line check and in this pipeline, so nothing else in it
 * can drop or skip a line before the check. The tests below also run the hook itself once per name.
 */
function hookRefusedLines(lines) {
  const hook = fs.readFileSync('.githooks/commit-msg', 'utf8');
  assert.match(hook, /^if grep -v '\^#' "\$COMMIT_MSG_FILE" \| LC_ALL=C grep -Eiq "\$ATTRIBUTION_PATTERN"; then\r?$/m, 'the hook still checks with this pipeline');
  assert.equal(hook.match(/ATTRIBUTION_PATTERN=/g).length, 1, 'the pattern is set once');
  const reads = hook.split(/\r?\n/).filter((l) => !l.trimStart().startsWith('#') && /\$COMMIT_MSG_FILE|\$\{?[1@*]/.test(l));
  assert.deepEqual(reads.map((l) => l.trim().split(' ')[0]), ['COMMIT_MSG_FILE=$1', 'FIRST_LINE=$(head', 'if'], `the hook reads the message only in its first-line check and in the pipeline: ${reads.join(' / ')}`);
  const pattern = hook.match(/^ATTRIBUTION_PATTERN='(.+)'\r?$/m)[1];
  for (const line of lines) assert.ok(!/[\r\n]/.test(line) && !line.startsWith('#'), 'one uncommented case per line');
  const file = path.join(os.tmpdir(), `aegis-lines-${process.pid}-${Math.random().toString(36).slice(2)}`);
  fs.writeFileSync(file, lines.join('\n') + '\n');
  const run = spawnSync('sh', ['-c', 'grep -v \'^#\' "$1" | LC_ALL=C grep -Ein "$2" | cut -d: -f1', 'sh', file, pattern], { encoding: 'utf8', env: { ...process.env, LC_ALL: 'en_US.UTF-8' } });
  fs.rmSync(file);
  assert.equal(run.status, 0, run.stderr);
  return new Set(run.stdout.split('\n').filter(Boolean).map((n) => Number(n) - 1));
}

test('Contributor process: a message may quote the attribution rule, a real trailer or footer is still refused (issue #37)', () => {
  // Quoted mentions (double quotes or backticks) pass, in the script, the description check and the hook.
  const quoted = [
    `(fix) Refuse a "${GEN} Claude Code" footer`,
    `(fix) Refuse a \`${GEN} Claude Code\` footer`,
    `(doc) Note\n\nThe check refuses "${GEN} Claude Code" and a \`${GEN} Copilot\` line.`,
  ];
  for (const m of quoted) {
    assert.deepEqual(checkMessage(m), [], m);
    assert.equal(hookStatus(m + '\n'), 0, `hook: ${m}`);
  }
  assert.deepEqual(checkPrBody(`The hook refuses footers such as "${GEN} [Claude Code](x)" in a description.`), []);

  // Every wrapper a footer can sit behind is still refused: main refused all of these.
  const hookCases = [];
  const wrappers = ['', ' ', '\t', '   ', '> ', '>> ', '- ', '* ', '1. ', '**', '__', '~~', '# ', '[', '(', '<p>', '<b>', '<!-- x -->', '![x](y)', '[x](y) ', 'Powered by AI. ', 'x'.repeat(5000), '\u{1F916} ', '\u{1F916}', '\u200b', '\u00a0', '<a href="u">', '&nbsp;', ': '];
  for (const wrapper of wrappers) {
    for (const footer of footers('Claude').concat(footers('Copilot'), footers('Gemini'), footers('ChatGPT'))) {
      const line = wrapper + footer;
      const label = JSON.stringify(line.length > 80 ? line.slice(-60) : line);
      for (const message of [`(feat) Add\n\n${line}`, `(feat) Add\n\n${line}\n`, `(feat) Add\r\n\r\n${line}\r\n`]) {
        assert.equal(checkMessage(message).length, 1, `script: ${label}`);
        assert.equal(checkPrBody(message).length, 1, `body: ${label}`);
      }
      // A line starting with # is a comment to the hook (and to git's default cleanup), on main as well.
      if (wrapper.length < 100 && wrapper !== '# ') hookCases.push(line);
    }
  }
  // The hook sees the whole matrix in one run, and a few cases through the hook itself for its exit status.
  const refused = hookRefusedLines(hookCases);
  hookCases.forEach((line, i) => assert.ok(refused.has(i), `hook: ${JSON.stringify(line)}`));
  for (const line of [hookCases[0], hookCases.find((l) => l.startsWith('\u{1F916}')), hookCases.find((l) => l.startsWith('<!-- x -->'))]) {
    assert.equal(hookStatus(`(feat) Add\n\n${line}`), 1, `hook: ${JSON.stringify(line)}`);
  }
  assert.equal(hookStatus(`(feat) Add\n\n${'x'.repeat(5000)}${GEN} Claude`), 1, 'hook: footer after a long line');
  // Trailers: at the start of a line, any case, the five names; a human co-author stays allowed.
  const trailers = [];
  for (const name of ['Claude <a@b.c>', 'Anthropic', 'GitHub Copilot <a@b.c>', 'Gemini', 'OpenAI', 'ChatGPT']) {
    for (const line of [`${COA} ${name}`, `${COA.toLowerCase()} ${name}`]) {
      assert.equal(checkMessage(`(feat) Add\n\n${line}`).length, 1, line);
      trailers.push(line);
    }
  }
  const refusedTrailers = hookRefusedLines(trailers);
  trailers.forEach((line, i) => assert.ok(refusedTrailers.has(i), `hook: ${line}`));
  // The hook itself, once for each name a footer or a trailer can carry (ten runs, not 450).
  for (const name of ['Claude', 'Copilot', 'Gemini', 'ChatGPT']) assert.equal(hookStatus(`(feat) Add\n\n${GEN} ${name}\n`), 1, `hook: ${GEN} ${name}`);
  for (const name of ['Claude', 'Anthropic', 'Copilot', 'Gemini', 'OpenAI', 'ChatGPT']) assert.equal(hookStatus(`(feat) Add\n\n${COA} ${name}\n`), 1, `hook: ${COA} ${name}`);
  assert.equal(hookStatus(`(feat) Add\n\n${trailers[0]}`), 1, `hook: ${trailers[0]}`);
  assert.deepEqual(checkMessage(`(feat) Add\n\n${COA} Jane Doe <jane@example.com>`), []);
  assert.equal(hookStatus(`(feat) Add\n\n${COA} Jane Doe <jane@example.com>\n`), 0);
});

test('Contributor process: the pull request title is checked, and the message check is its own workflow that re-runs on an edit (issues #30, #82, #83)', () => {
  assert.deepEqual(checkPrTitle('(fix) Resolve DNS timeout'), []);
  assert.equal(checkPrTitle('Resolve DNS timeout').length, 1);
  assert.equal(checkPrTitle(undefined).length, 1);
  const wf = fs.readFileSync('.github/workflows/check-messages.yml', 'utf8');
  assert.match(wf, /types: \[opened, synchronize, reopened, edited\]/);
  assert.match(wf, /^  check-messages:/m, 'the job keeps the name check-messages');
  assert.match(wf, /PR_TITLE: \$\{\{ github\.event\.pull_request\.title \}\}/);
  assert.match(wf, /PR_BODY: \$\{\{ github\.event\.pull_request\.body \}\}/);
  assert.match(wf, /cancel-in-progress: true/);
  assert.match(wf, /group: check-messages-\$\{\{ github\.event\.pull_request\.number \}\}/);
  assert.doesNotMatch(wf, /run:.*\$\{\{/, 'untrusted text only through env');
  assert.doesNotMatch(wf, /pull_request_target/);
  assert.match(wf, /permissions:\r?\n {2}contents: read\r?\n {2}pull-requests: read/);
  assert.doesNotMatch(wf, /: write/, 'no write permission');
  // The build workflow keeps main's triggers, so its required job is never skipped by an edit.
  const ci = fs.readFileSync('.github/workflows/ci.yml', 'utf8');
  assert.doesNotMatch(ci, /edited/);
  assert.doesNotMatch(ci, /github\.event\.action/);
  assert.doesNotMatch(ci, /check-commit-messages/);
});

test('Contributor process: the commit message check passes on this repository\'s own history', () => {
  const head = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  const count = Number(execFileSync('git', ['rev-list', '--count', 'HEAD'], { encoding: 'utf8' }).trim());
  if (count < 2) return; // A shallow clone has no range to check.
  const run = spawnSync(process.execPath, ['scripts/check-commit-messages.mjs', `${head}~1..${head}`], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);
  assert.equal(spawnSync(process.execPath, ['scripts/check-commit-messages.mjs', 'not a range'], { encoding: 'utf8' }).status, 2);
});
