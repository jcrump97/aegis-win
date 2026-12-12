#!/usr/bin/env node
/**
 * Checks the `## Reviews` section of a pull request description against GitHub itself, so a review
 * record cannot cite commits, tests, CI runs, lines or issues that do not exist. The format it reads
 * is in documentation/REVIEWS_RECORD.md.
 *
 * CI (.github/workflows/verify-reviews.yml) runs it on `pull_request_target`, from the base branch,
 * with a read-only token. It never checks out, builds or runs the pull request's code: everything it
 * knows about the pull request comes from the REST API (`contents` at a SHA, never code search).
 * The description and every file it reads are untrusted text: they are parsed, never evaluated, and
 * never reach a shell.
 *
 *   node scripts/verify-reviews.mjs                       # in CI: reads GITHUB_EVENT_PATH
 *   node scripts/verify-reviews.mjs --pr 150              # locally: the PR's live description
 *   node scripts/verify-reviews.mjs --pr 150 --body-file x.md   # locally: that text as the description
 *
 * Every run writes a snapshot of the section (its SHA-256 and the text) into the job summary, so an
 * edit made after a run leaves a trace in the run history.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';

export const SEVERITIES = ['must-fix', 'should-fix', 'minor'];
export const STATUSES = ['fixed', 'filed', 'open'];
export const FIELDS = ['Reviewer', 'Date', 'Commits', 'CI'];
export const FINDING_COLUMNS = ['#', 'Severity', 'Finding', 'Where', 'Status', 'Fix', 'Test'];
/** The check run this workflow creates, left out when the head's CI is judged. */
export const SELF_CHECK = 'verify-reviews';
const OK_CONCLUSIONS = new Set(['success', 'neutral', 'skipped']);
const LIMITS = { bodyBytes: 256 * 1024, rounds: 50, findings: 300, prCommits: 250 };

const SHA = /^[0-9a-f]{7,40}$/;
const SAFE_PATH = /^[A-Za-z0-9_@+.\- ]+(\/[A-Za-z0-9_@+.\- ]+)*$/;
/** A repository-relative path: plain characters, no empty, "." or ".." part. */
const safePath = (p) => SAFE_PATH.test(p) && !p.split('/').some((part) => part === '.' || part === '..');

// ---------------------------------------------------------------- parsing (pure, no network)

/** Splits text into lines, remembering which sit inside a fenced code block. */
function linesOf(text) {
  const out = [];
  let fence = null;
  for (const raw of text.split(/\r?\n/)) {
    const m = raw.match(/^ {0,3}(`{3,}|~{3,})/);
    if (fence === null && m) {
      fence = m[1];
      out.push({ text: raw, fenced: true });
    } else if (fence !== null) {
      if (m && m[1][0] === fence[0] && m[1].length >= fence.length && raw.trim() === m[1]) fence = null;
      out.push({ text: raw, fenced: true });
    } else {
      out.push({ text: raw, fenced: false });
    }
  }
  return out;
}

/**
 * The `## Reviews` section, from its heading to the next level-two heading or the end, byte for byte
 * as the description holds it. `count` is how many such headings there are (only one is allowed).
 */
export function extractReviews(body) {
  const text = body ?? '';
  const parts = text.split(/(?<=\n)/); // keeps each line's own ending, so the slice is exact
  const lines = linesOf(text);
  let start = -1;
  let end = parts.length;
  let count = 0;
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].fenced) continue;
    if (/^##\s+Reviews\s*$/.test(lines[i].text)) {
      count += 1;
      if (start < 0) start = i;
    } else if (start >= 0 && end === parts.length && /^##\s/.test(lines[i].text)) {
      end = i;
    }
  }
  if (start < 0) return { text: null, count };
  return { text: parts.slice(start, end).join(''), count };
}

/** Table cells, split on `|` that is not escaped, with outer pipes dropped and cells trimmed. */
export function splitRow(line) {
  let s = line.trim();
  if (s.startsWith('|')) s = s.slice(1);
  if (s.endsWith('|') && !s.endsWith('\\|')) s = s.slice(0, -1);
  const cells = [];
  let cur = '';
  for (let i = 0; i < s.length; i += 1) {
    if (s[i] === '\\' && s[i + 1] === '|') {
      cur += '|';
      i += 1;
    } else if (s[i] === '|') {
      cells.push(cur.trim());
      cur = '';
    } else {
      cur += s[i];
    }
  }
  cells.push(cur.trim());
  return cells;
}

const isSeparator = (cells) => cells.length > 0 && cells.every((c) => /^:?-{3,}:?$/.test(c));
/** A cell's value with one pair of surrounding backticks taken off. */
const bare = (cell) => {
  const m = cell.match(/^`([^`]*)`$/);
  return (m ? m[1] : cell).trim();
};
const isDash = (cell) => ['-', '—', '–', ''].includes(bare(cell));

function parseWhere(cell) {
  if (isDash(cell)) return { ok: true, value: null };
  const m = bare(cell).match(/^([^:]+):(\d+)(?:-(\d+))?$/);
  if (!m || !safePath(m[1])) return { ok: false };
  const from = Number(m[2]);
  const to = m[3] === undefined ? from : Number(m[3]);
  if (from < 1 || to < from) return { ok: false };
  return { ok: true, value: { path: m[1], from, to } };
}

function parseTest(cell) {
  const v = bare(cell);
  const at = v.indexOf('::');
  const file = bare((at < 0 ? v : v.slice(0, at)).trim());
  const name = at < 0 ? null : bare(v.slice(at + 2).trim());
  if (!safePath(file)) return { ok: false };
  if (name !== null && name.length === 0) return { ok: false };
  return { ok: true, value: { file, name } };
}

function parseFinding(cells, where, round, expected, problems) {
  const p = (msg) => problems.push(`${where}: ${msg}`);
  if (cells.length !== FINDING_COLUMNS.length) return p(`a finding row needs ${FINDING_COLUMNS.length} cells, found ${cells.length}`);
  const [num, sevCell, text, whereCell, statusCell, fixCell, testCell] = cells;
  const f = { round, number: Number(bare(num)), line: where };
  if (bare(num) !== String(expected)) p(`findings are numbered from 1 in order; expected ${expected}, found "${bare(num)}"`);
  f.severity = bare(sevCell).toLowerCase();
  if (!SEVERITIES.includes(f.severity)) p(`severity must be one of ${SEVERITIES.join(', ')} (found "${bare(sevCell)}")`);
  if (bare(text).length === 0) p('the finding needs a one-line description');
  const w = parseWhere(whereCell);
  if (!w.ok) p(`Where must be path:line, path:from-to or "-" (found "${bare(whereCell)}")`);
  f.where = w.value;
  const st = bare(statusCell).match(/^(fixed|filed|open)(?:\s+#(\d+))?$/i);
  if (!st) {
    p(`Status must be "fixed", "filed #N" or "open" (found "${bare(statusCell)}")`);
    return f;
  }
  f.status = st[1].toLowerCase();
  f.issue = st[2] === undefined ? null : Number(st[2]);
  if (f.status === 'filed' && f.issue === null) p('a filed finding names its issue: "filed #N"');
  if (f.status !== 'filed' && f.issue !== null) p(`only a filed finding names an issue (found "${bare(statusCell)}")`);
  if (f.status === 'fixed') {
    const fix = bare(fixCell).toLowerCase();
    if (!SHA.test(fix)) p(`a fixed finding names its fix commit, 7 to 40 hex digits (found "${bare(fixCell)}")`);
    else f.fix = fix;
    const t = parseTest(testCell);
    if (isDash(testCell) || !t.ok) p(`a fixed finding names its test as path or "path :: test name" (found "${bare(testCell)}")`);
    else f.test = t.value;
  } else {
    if (!isDash(fixCell)) p(`only a fixed finding names a fix commit (found "${bare(fixCell)}")`);
    if (!isDash(testCell)) p(`only a fixed finding names a test (found "${bare(testCell)}")`);
  }
  return f;
}

function parseField(name, value, where, round, problems) {
  const p = (msg) => problems.push(`${where}: ${msg}`);
  const v = bare(value);
  switch (name) {
    case 'Reviewer':
      if (/^(cse|session)_[A-Za-z0-9]{8,}$/.test(v)) round.reviewer = v;
      else p(`Reviewer must be the reviewing session's id, cse_… or session_… (found "${v}")`);
      break;
    case 'Date': {
      const d = new Date(`${v}T00:00:00Z`);
      if (/^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === v) round.date = v;
      else p(`Date must be YYYY-MM-DD (found "${v}")`);
      break;
    }
    case 'Commits': {
      const m = v.toLowerCase().match(/^`?([0-9a-f]{7,40})`?\s*\.\.\s*`?([0-9a-f]{7,40})`?$/);
      if (m) round.commits = { from: m[1], to: m[2] };
      else p(`Commits must be a range "from..to" of 7 to 40 hex digits each (found "${v}")`);
      break;
    }
    case 'CI': {
      const m = v.match(/^run\s+`?(\d{1,20})`?\s+on\s+`?([0-9a-fA-F]{7,40})`?$/);
      if (m) round.ci = { id: m[1], sha: m[2].toLowerCase() };
      else p(`CI must read "run <id> on <sha>" (found "${v}")`);
      break;
    }
    default:
      p(`unknown field "${name}"; the fields are ${FIELDS.join(', ')}`);
  }
}

/**
 * Reads the section into rounds, findings and the closing open-issues line. Anything that does not
 * fit the format is a problem: the check fails closed rather than skipping what it cannot read.
 */
export function parseReviews(section) {
  const problems = [];
  const rounds = [];
  let openIssues = null;
  let openIssuesLines = 0;
  let round = null;
  let findingCount = 0;
  const lines = linesOf(section);
  let i = 1; // line 0 is the heading
  while (i < lines.length) {
    const { text, fenced } = lines[i];
    const where = `Reviews line ${i + 1}`;
    if (fenced) {
      i += 1;
      continue;
    }
    const heading = text.match(/^###\s+Round\s+(\d+)\b/i);
    if (heading) {
      if (openIssuesLines > 0) problems.push(`${where}: the "Open issues:" line comes after the last round`);
      round = { number: Number(heading[1]), heading: text.trim(), fields: new Set(), findings: [], findingsTable: false, noFindings: false, line: where };
      if (round.number !== rounds.length + 1) problems.push(`${where}: rounds are numbered from 1 in order; expected Round ${rounds.length + 1}, found Round ${round.number}`);
      rounds.push(round);
      i += 1;
      continue;
    }
    if (/^#{1,6}\s/.test(text)) {
      problems.push(`${where}: unexpected heading "${text.trim()}"; each round's heading is "### Round N"`);
      round = null;
      i += 1;
      continue;
    }
    const open = text.trim().match(/^Open issues:\s*(.*?)\.?$/i);
    if (open) {
      openIssuesLines += 1;
      const list = open[1].trim();
      if (/^none$/i.test(list)) openIssues = [];
      else if (/^#\d+(\s*,\s*#\d+)*$/.test(list)) openIssues = list.split(',').map((s) => Number(s.trim().slice(1)));
      else problems.push(`${where}: "Open issues:" lists issue numbers like "#12, #13" or says "none" (found "${list}")`);
      round = null;
      i += 1;
      continue;
    }
    if (/^No findings\.?$/i.test(text.trim())) {
      if (round) round.noFindings = true;
      else problems.push(`${where}: "No findings" outside a round`);
      i += 1;
      continue;
    }
    if (text.trim().startsWith('|')) {
      const block = [];
      while (i < lines.length && !lines[i].fenced && lines[i].text.trim().startsWith('|')) {
        block.push({ cells: splitRow(lines[i].text), where: `Reviews line ${i + 1}` });
        i += 1;
      }
      if (!round) {
        problems.push(`${where}: a table outside a round`);
        continue;
      }
      if (block.length < 2 || !isSeparator(block[1].cells)) {
        problems.push(`${where}: a table needs a header row and a separator row`);
        continue;
      }
      const header = block[0].cells.map((c) => c.toLowerCase());
      const rows = block.slice(2);
      if (header.join('|') === 'field|value') {
        for (const row of rows) {
          if (row.cells.length !== 2) {
            problems.push(`${row.where}: a field row has 2 cells, found ${row.cells.length}`);
            continue;
          }
          const name = bare(row.cells[0]);
          if (round.fields.has(name)) problems.push(`${row.where}: field "${name}" given twice`);
          round.fields.add(name);
          parseField(name, row.cells[1], row.where, round, problems);
        }
      } else if (header.join('|') === FINDING_COLUMNS.join('|').toLowerCase()) {
        if (round.findingsTable) problems.push(`${where}: a round has one findings table`);
        round.findingsTable = true;
        for (const row of rows) {
          findingCount += 1;
          round.findings.push(parseFinding(row.cells, row.where, round.number, round.findings.length + 1, problems));
        }
      } else {
        problems.push(`${where}: unknown table; a round has a "Field | Value" table and a findings table with columns ${FINDING_COLUMNS.join(' | ')}`);
      }
      continue;
    }
    i += 1; // prose is allowed and not checked
  }

  if (rounds.length === 0) problems.push('the Reviews section has no "### Round N" heading');
  if (rounds.length > LIMITS.rounds) problems.push(`more than ${LIMITS.rounds} rounds`);
  if (findingCount > LIMITS.findings) problems.push(`more than ${LIMITS.findings} findings`);
  for (const r of rounds) {
    for (const name of FIELDS) if (!r.fields.has(name)) problems.push(`Round ${r.number}: the "Field | Value" table has no ${name} row`);
    if (r.findings.length === 0 && !r.noFindings) problems.push(`Round ${r.number}: a round lists its findings in a table, or says "No findings."`);
    if (r.findings.length > 0 && r.noFindings) problems.push(`Round ${r.number}: says "No findings." but lists findings`);
  }
  if (openIssuesLines === 0) problems.push('the section ends with an "Open issues:" line ("Open issues: none" when there are none)');
  if (openIssuesLines > 1) problems.push('more than one "Open issues:" line');
  return { rounds, openIssues: openIssues ?? [], problems };
}

// ---------------------------------------------------------------- verification against GitHub

const countLines = (text) => {
  if (text.length === 0) return 0;
  const n = text.split('\n').length;
  return text.endsWith('\n') ? n - 1 : n;
};
const escapeRegExp = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Whether a test of that name is defined in the file: a Rust `fn`, or a quoted name in a script. */
export function definesTest(file, source, name) {
  if (file.endsWith('.rs')) return new RegExp(`\\bfn\\s+${escapeRegExp(name)}\\s*[<(]`).test(source);
  if (/\.(m?js|cjs|ts|tsx)$/.test(file)) {
    const q = escapeRegExp(name);
    return new RegExp(`(['"\`])${q}\\1`).test(source);
  }
  return source.includes(name);
}

/**
 * Checks a parsed record against the pull request on GitHub. `gh` is the API (see makeGitHub);
 * `pr` is `{ number, headSha }`. Returns `{ problems, notes }`; any problem fails the check.
 */
export async function verifyReviews(parsed, pr, gh, { waitForCi = async () => {} } = {}) {
  const problems = [];
  const notes = [];
  const commits = await gh.prCommits(pr.number);
  if (commits.length >= LIMITS.prCommits) {
    problems.push(`the pull request has ${commits.length} or more commits; GitHub lists at most ${LIMITS.prCommits}, so coverage cannot be checked`);
    return { problems, notes };
  }
  const prSet = new Set(commits);
  const head = pr.headSha;
  if (!prSet.has(head)) problems.push(`the head ${head.slice(0, 7)} is not among the pull request's commits`);

  /** A PR commit by full SHA or unique prefix; reports and returns null otherwise. */
  const prCommit = (sha, what) => {
    const hits = commits.filter((c) => c.startsWith(sha));
    if (hits.length === 1) return hits[0];
    problems.push(hits.length === 0 ? `${what}: ${sha} is not a commit of this pull request` : `${what}: ${sha} matches more than one commit of this pull request`);
    return null;
  };

  const covered = new Set();
  for (const r of parsed.rounds) {
    const label = `Round ${r.number}`;
    let to = null;
    if (r.commits) {
      to = prCommit(r.commits.to, `${label} Commits`);
      let from = commits.find((c) => c.startsWith(r.commits.from)) ?? null;
      if (from && commits.filter((c) => c.startsWith(r.commits.from)).length > 1) {
        problems.push(`${label} Commits: ${r.commits.from} matches more than one commit of this pull request`);
        from = null;
      } else if (!from) {
        // The start may be outside the pull request (its base), but it must be a commit the head descends from.
        const base = await gh.commit(r.commits.from);
        if (!base) problems.push(`${label} Commits: ${r.commits.from} is not a commit in this repository`);
        else {
          const toHead = await gh.compare(base, head);
          if (!toHead || !['ahead', 'identical'].includes(toHead.status)) problems.push(`${label} Commits: ${r.commits.from} is not a commit of this pull request or a base it starts from`);
          else from = base;
        }
      }
      if (from && to) {
        const range = await gh.compare(from, to);
        if (!range || range.status !== 'ahead') problems.push(`${label} Commits: ${r.commits.from}..${r.commits.to} is not a range (${r.commits.from} does not come before ${r.commits.to})`);
        else for (const c of range.commits) if (prSet.has(c)) covered.add(c);
      }
    }
    if (r.ci) {
      const sha = prCommit(r.ci.sha, `${label} CI`);
      const run = await gh.run(r.ci.id);
      if (!run) problems.push(`${label} CI: run ${r.ci.id} does not exist in this repository`);
      else {
        if (sha && run.head_sha !== sha) problems.push(`${label} CI: run ${r.ci.id} ran on ${String(run.head_sha).slice(0, 7)}, not ${r.ci.sha}`);
        if (run.status !== 'completed' || run.conclusion !== 'success') problems.push(`${label} CI: run ${r.ci.id} did not succeed (${run.status}, ${run.conclusion ?? 'no conclusion'})`);
      }
      if (sha && to && sha !== to) problems.push(`${label} CI: the run is on ${r.ci.sha}, but the round's last commit is ${r.commits.to}`);
    }
    for (const f of r.findings) {
      const tag = `${label} finding ${f.number}`;
      if (f.where) {
        if (!to) problems.push(`${tag}: ${f.where.path}:${f.where.from} cannot be checked without the round's last commit`);
        else {
          const source = await gh.fileAt(f.where.path, to);
          if (source === null) problems.push(`${tag}: ${f.where.path} does not exist at ${to.slice(0, 7)}`);
          else if (countLines(source) < f.where.to) problems.push(`${tag}: ${f.where.path} has ${countLines(source)} lines at ${to.slice(0, 7)}, so line ${f.where.to} does not exist`);
        }
      }
      if (f.status === 'fixed') {
        if (f.fix) prCommit(f.fix, `${tag} Fix`);
        if (f.test) {
          const source = await gh.fileAt(f.test.file, head);
          if (source === null) problems.push(`${tag}: test file ${f.test.file} does not exist at the head ${head.slice(0, 7)}`);
          else if (f.test.name !== null && !definesTest(f.test.file, source, f.test.name)) problems.push(`${tag}: ${f.test.file} defines no test "${f.test.name}" at the head ${head.slice(0, 7)}`);
        }
      } else if (f.status === 'filed') {
        if (f.issue !== null) await checkIssue(gh, f.issue, tag, problems);
        if (f.severity !== 'minor') notes.push(`${tag}: a ${f.severity} finding was filed as #${f.issue} instead of fixed here; only the maintainer can decide that`);
      } else if (f.status === 'open') {
        if (f.severity === 'minor') notes.push(`${tag}: a minor finding is still open`);
        else problems.push(`${tag}: a ${f.severity} finding is still open`);
      }
    }
  }
  for (const n of parsed.openIssues) await checkIssue(gh, n, 'Open issues', problems);

  const missing = commits.filter((c) => !covered.has(c));
  if (missing.length > 0 && parsed.rounds.length > 0) {
    problems.push(`no round covers ${missing.length} commit(s) of this pull request: ${missing.map((c) => c.slice(0, 7)).join(', ')}`);
  }

  // The head's CI is judged last, and only when the record holds: there is no point waiting otherwise.
  if (problems.length === 0 && parsed.problems.length === 0) await waitForCi();
  const runs = latestPerName(await gh.checkRuns(head));
  if (runs.length === 0) problems.push(`no CI has run on the head ${head.slice(0, 7)}`);
  for (const run of runs) {
    if (run.status !== 'completed') problems.push(`CI on the head ${head.slice(0, 7)}: "${run.name}" has not finished (${run.status})`);
    else if (!OK_CONCLUSIONS.has(run.conclusion)) problems.push(`CI on the head ${head.slice(0, 7)}: "${run.name}" concluded ${run.conclusion}`);
  }
  return { problems, notes };
}

async function checkIssue(gh, n, tag, problems) {
  const issue = await gh.issue(n);
  if (!issue) problems.push(`${tag}: issue #${n} does not exist`);
  else if (issue.pull_request) problems.push(`${tag}: #${n} is a pull request, not an issue`);
}

/** The newest check run of each name, leaving out this workflow's own. */
export function latestPerName(checkRuns) {
  const byName = new Map();
  for (const run of checkRuns) {
    if (run.name === SELF_CHECK) continue;
    const seen = byName.get(run.name);
    if (!seen || run.id > seen.id) byName.set(run.name, run);
  }
  return [...byName.values()];
}

// ---------------------------------------------------------------- snapshot and report

/** The section's SHA-256 (over its UTF-8 bytes, as the description holds them) and a fence that holds it. */
export function snapshot(text) {
  const sha256 = crypto.createHash('sha256').update(text, 'utf8').digest('hex');
  const longest = Math.max(2, ...[...text.matchAll(/`+/g)].map((m) => m[0].length));
  const fence = '`'.repeat(longest + 1);
  return { sha256, fence };
}

/** Plain-text lines for the log and the job summary. Untrusted text only ever sits inside a fence. */
export function report({ pr, section, problems, notes }, { includeText = true, verdict: withVerdict = true } = {}) {
  const verdict = problems.length === 0 ? 'PASS: the Reviews record matches GitHub.' : `FAIL: ${problems.length} problem(s) in the Reviews record.`;
  const out = [`## Reviews record check: pull request #${pr.number}`, '', `Head: \`${pr.headSha}\``, ''];
  if (withVerdict) out.push(`**${verdict}**`, '');
  const block = (title, items) => {
    if (items.length === 0) return;
    const body = items.map((p) => `- ${p}`).join('\n');
    const { fence } = snapshot(body);
    out.push(`### ${title}`, '', fence, body, fence, '');
  };
  block('Problems', problems);
  block('Notes', notes);
  if (section !== null) {
    const { sha256, fence } = snapshot(section);
    out.push('### Snapshot of the Reviews section as checked', '', `SHA-256: \`${sha256}\``, '');
    if (includeText) out.push(`${fence}text`, section.endsWith('\n') ? section.slice(0, -1) : section, fence, '');
  } else {
    out.push('### Snapshot of the Reviews section as checked', '', 'The description has no `## Reviews` section.', '');
  }
  return out.join('\n');
}

// ---------------------------------------------------------------- GitHub REST client

/** A small REST client with a cache. Only GET requests; every path part from the description is encoded. */
export function makeGitHub({ token, repo, fetchImpl = fetch, apiUrl = 'https://api.github.com' }) {
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo ?? '')) throw new Error('GITHUB_REPOSITORY must be owner/name');
  const cache = new Map();
  let calls = 0;
  const get = async (path, accept = 'application/vnd.github+json') => {
    const key = `${accept} ${path}`;
    if (cache.has(key)) return cache.get(key);
    calls += 1;
    if (calls > 600) throw new Error('more than 600 API calls; the record is too large to check');
    const res = await fetchImpl(`${apiUrl}/repos/${repo}${path}`, {
      headers: { Accept: accept, Authorization: `Bearer ${token}`, 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'aegis-win-verify-reviews' },
    });
    let value;
    if (res.status === 404 || res.status === 422) value = null;
    else if (!res.ok) throw new Error(`GitHub answered ${res.status} for ${path}`);
    else value = accept.endsWith('raw') ? await res.text() : await res.json();
    cache.set(key, value);
    return value;
  };
  const enc = encodeURIComponent;
  return {
    async pull(n) {
      return get(`/pulls/${enc(n)}`);
    },
    async prCommits(n) {
      const all = [];
      for (let page = 1; page <= 3; page += 1) {
        const batch = (await get(`/pulls/${enc(n)}/commits?per_page=100&page=${page}`)) ?? [];
        all.push(...batch.map((c) => c.sha));
        if (batch.length < 100) break;
      }
      return all;
    },
    async commit(sha) {
      if (!SHA.test(sha)) return null;
      return (await get(`/commits/${enc(sha)}`))?.sha ?? null;
    },
    async compare(from, to) {
      const out = { status: null, commits: [] };
      for (let page = 1; page <= 3; page += 1) {
        const c = await get(`/compare/${enc(from)}...${enc(to)}?per_page=100&page=${page}`);
        if (!c) return null;
        out.status = c.status;
        out.commits.push(...c.commits.map((x) => x.sha));
        if (c.commits.length < 100) break;
      }
      return out;
    },
    async fileAt(path, sha) {
      if (!safePath(path) || !/^[0-9a-f]{40}$/.test(sha)) return null;
      const body = await get(`/contents/${path.split('/').map(enc).join('/')}?ref=${enc(sha)}`, 'application/vnd.github.raw');
      return typeof body === 'string' ? body : null;
    },
    async run(id) {
      if (!/^\d+$/.test(String(id))) return null;
      return get(`/actions/runs/${enc(id)}`);
    },
    async checkRuns(sha) {
      const all = [];
      for (let page = 1; page <= 5; page += 1) {
        const r = (await get(`/commits/${enc(sha)}/check-runs?per_page=100&page=${page}`)) ?? { check_runs: [] };
        all.push(...r.check_runs);
        if (r.check_runs.length < 100) break;
      }
      return all;
    },
    async issue(n) {
      return get(`/issues/${enc(n)}`);
    },
    /** Drops cached check runs, so a wait sees new results. */
    forgetCheckRuns() {
      for (const key of [...cache.keys()]) if (key.includes('/check-runs?')) cache.delete(key);
    },
  };
}

/** Waits for the head's other checks to finish, up to `minutes`. */
function ciWaiter(gh, headSha, minutes) {
  return async () => {
    const deadline = Date.now() + minutes * 60_000;
    for (;;) {
      gh.forgetCheckRuns();
      const runs = latestPerName(await gh.checkRuns(headSha));
      if (runs.length > 0 && runs.every((r) => r.status === 'completed')) return;
      if (Date.now() >= deadline) return;
      await new Promise((r) => setTimeout(r, 30_000));
      gh.forgetCheckRuns();
    }
  };
}

/** Checks one pull request. `body` overrides the live description (local dry runs). */
export async function checkPullRequest({ gh, number, body, waitMinutes = 0 }) {
  const pull = await gh.pull(number);
  if (!pull) throw new Error(`pull request #${number} not found`);
  const pr = { number: pull.number, headSha: pull.head.sha };
  const text = body ?? pull.body ?? '';
  const problems = [];
  let notes = [];
  if (Buffer.byteLength(text, 'utf8') > LIMITS.bodyBytes) {
    problems.push(`the description is larger than ${LIMITS.bodyBytes} bytes`);
    return { pr, section: null, problems, notes };
  }
  const { text: section, count } = extractReviews(text);
  if (count > 1) problems.push('the description has more than one "## Reviews" section');
  if (section === null) {
    problems.push('the description has no "## Reviews" section, so no review is recorded');
    return { pr, section, problems, notes };
  }
  const parsed = parseReviews(section);
  problems.push(...parsed.problems);
  const verified = await verifyReviews(parsed, pr, gh, { waitForCi: ciWaiter(gh, pr.headSha, waitMinutes) });
  problems.push(...verified.problems);
  notes = verified.notes;
  return { pr, section, problems, notes };
}

/** Prints text whose untrusted parts may look like workflow commands, with those commands switched off. */
function printSafely(text) {
  const token = crypto.randomBytes(16).toString('hex');
  if (process.env.GITHUB_ACTIONS) console.log(`::stop-commands::${token}`);
  console.log(text);
  if (process.env.GITHUB_ACTIONS) console.log(`::${token}::`);
}

const appendSummary = (text) => {
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${text}\n`);
};

async function main() {
  const args = process.argv.slice(2);
  const opt = (name) => {
    const i = args.indexOf(name);
    return i < 0 ? undefined : args[i + 1];
  };
  let number = opt('--pr');
  const bodyFile = opt('--body-file');
  const snapshotOut = opt('--snapshot-out');
  if (number === undefined && process.env.GITHUB_EVENT_PATH) {
    const event = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
    number = event.pull_request?.number;
  }
  if (!/^\d+$/.test(String(number ?? '')) || (bodyFile && snapshotOut)) {
    console.error('Usage: node scripts/verify-reviews.mjs [--pr <number>] [--body-file <path> | --snapshot-out <path>]');
    process.exit(2);
  }
  const gh = makeGitHub({ token: process.env.GITHUB_TOKEN, repo: process.env.GITHUB_REPOSITORY });

  if (snapshotOut) {
    // Step one in CI: keep the description as it is now and record its Reviews section, before any
    // wait, so the snapshot is in the run even if a later edit cancels the run.
    const pull = await gh.pull(Number(number));
    if (!pull) throw new Error(`pull request #${number} not found`);
    const body = pull.body ?? '';
    fs.writeFileSync(snapshotOut, body);
    const { text: section } = extractReviews(body);
    const text = report({ pr: { number: pull.number, headSha: pull.head.sha }, section, problems: [], notes: [] }, { verdict: false });
    appendSummary(text);
    printSafely(text);
    return;
  }

  const waitMinutes = Number(process.env.REVIEWS_CI_WAIT_MINUTES ?? 0);
  const result = await checkPullRequest({ gh, number: Number(number), body: bodyFile ? fs.readFileSync(bodyFile, 'utf8') : undefined, waitMinutes });
  const text = report(result, { includeText: !process.env.GITHUB_ACTIONS });
  appendSummary(text);
  printSafely(text);
  process.exit(result.problems.length === 0 ? 0 : 1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => {
    console.error(`[verify-reviews] ${e.message}`);
    process.exit(1);
  });
}
