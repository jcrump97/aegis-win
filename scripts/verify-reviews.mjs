#!/usr/bin/env node
/**
 * Checks the `## Reviews` section of a pull request description against GitHub itself, so a review
 * record cannot cite commits, tests, CI runs, lines or issues that do not exist, or that are not what
 * the record says they are. The format it reads is in documentation/REVIEWS_RECORD.md.
 *
 * CI (.github/workflows/verify-reviews.yml) runs it on `pull_request_target`, from the base branch,
 * with a read-only token. It never checks out, builds or runs the pull request's code: it reads the
 * description and title from the event, and everything else through the REST API (`contents` at a
 * SHA, never code search). The description and every file it reads are untrusted text: they are
 * parsed, never evaluated, and never reach a shell.
 *
 * The format is strict on purpose. People read the description as GitHub renders it, so anything that
 * could render differently from how this script reads it (HTML, a heading in another form, a table row
 * without its pipes, an indented line) is refused rather than guessed at.
 *
 *   node scripts/verify-reviews.mjs --snapshot        # CI job one: the event's section, hashed, to the summary
 *   node scripts/verify-reviews.mjs                   # CI job two: check the event's description
 *   node scripts/verify-reviews.mjs --pr 150 [--body-file x.md]   # locally, against the live pull request
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';

export const SEVERITIES = ['must-fix', 'should-fix', 'minor'];
export const FIELDS = ['Reviewer', 'Date', 'Commits', 'CI'];
export const FINDING_COLUMNS = ['#', 'Severity', 'Finding', 'Where', 'Status', 'Fix', 'Test'];
/** The workflow a round's CI run must come from: the build and test pipeline. */
export const CI_WORKFLOW = '.github/workflows/ci.yml';
/** The workflows the head must have run, and passed, on its pull request. */
export const EXPECTED_WORKFLOWS = ['.github/workflows/ci.yml', '.github/workflows/check-messages.yml'];
/** This check's own workflow, left out when the head's CI is judged. */
export const SELF_WORKFLOW = '.github/workflows/verify-reviews.yml';
export const BUG_FIX_TAGS = ['fix', 'security'];
export const TEST_FILE = /\.(rs|mjs|cjs|js|ts|tsx)$/;
const OK_CONCLUSIONS = new Set(['success', 'neutral', 'skipped']);
export const LIMITS = { bodyBytes: 256 * 1024, rounds: 30, findings: 100, prCommits: 250, apiCalls: 800 };

const SHA = /^[0-9a-f]{7,40}$/;
const FULL_SHA = /^[0-9a-f]{40}$/;
const SAFE_PATH = /^[A-Za-z0-9_@+.\- ]+(\/[A-Za-z0-9_@+.\- ]+)*$/;
/** A repository-relative path: plain characters, no empty, "." or ".." part. */
export const safePath = (p) => SAFE_PATH.test(p) && !p.split('/').some((part) => part === '.' || part === '..');
const workflowPath = (run) => String(run?.path ?? '').replace(/@.*$/, '');

// ---------------------------------------------------------------- Markdown, read the way GitHub renders it
//
// The description is read line by line. The only HTML allowed anywhere is an HTML comment on lines of
// its own, set off by a blank line above it; any other HTML (a tag, a comment inside a line, `<?`,
// `<![CDATA[`) is refused, because GitHub would show or hide it in ways a line reader cannot follow.
// A code fence counts only when it starts in the first column, so it cannot belong to a list or quote
// that GitHub ends sooner than the fence.

const FENCE_AT_START = /^(`{3,}|~{3,})(.*)$/;
const fenceOpen = (line) => {
  const m = line.match(FENCE_AT_START);
  // A backtick fence's info string may not hold a backtick; such a line is not a fence.
  return m && !(m[1][0] === '`' && m[2].includes('`')) ? m[1] : null;
};
const fenceCloses = (line, fence) => {
  const m = line.match(/^ {0,3}(`{3,}|~{3,})[ \t]*$/);
  return Boolean(m && m[1][0] === fence[0] && m[1].length >= fence.length);
};
const isBlank = (s) => s === undefined || /^[ \t]*$/.test(s);
const COMMENT_START = /^ {0,3}<!--/;
const COMMENT_MARKS = /<!--|-->|--!>/;

/** A line's text outside code spans, read as GitHub reads it: a backslash escapes the next character. */
export function outsideCode(line) {
  let out = '';
  let i = 0;
  while (i < line.length) {
    if (line[i] === '\\' && i + 1 < line.length) {
      out += '  ';
      i += 2;
      continue;
    }
    if (line[i] === '`') {
      let n = 0;
      while (line[i + n] === '`') n += 1;
      // The span closes at the next run of exactly as many backticks.
      let j = i + n;
      let close = -1;
      while (j < line.length) {
        if (line[j] !== '`') {
          j += 1;
          continue;
        }
        let m = 0;
        while (line[j + m] === '`') m += 1;
        if (m === n) {
          close = j;
          break;
        }
        j += m;
      }
      if (close < 0) {
        out += line.slice(i, i + n);
        i += n;
      } else {
        out += ' '.repeat(close + n - i);
        i = close + n;
      }
      continue;
    }
    out += line[i];
    i += 1;
  }
  return out;
}

const AUTOLINK = /<[A-Za-z][A-Za-z0-9+.-]{1,31}:[^\s<>]*>|<[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*>/g;
const htmlIn = (text) => /<[A-Za-z!/?]/.test(outsideCode(text).replace(AUTOLINK, ''));
/**
 * Whether a line holds HTML outside code. A line with a pipe may be a table row, where GitHub reads
 * code spans cell by cell, so it is checked both whole and cell by cell.
 */
export const hasHtml = (line) => htmlIn(line) || (line.includes('|') && splitRow(line).some(htmlIn));

/**
 * The description's lines as GitHub reads them: `text` with HTML comments turned into spaces (so a
 * line that held only a comment reads as blank), `fenced` inside a code fence, `comment` for a comment
 * line, and the problems found on the way.
 */
export function scanDescription(body) {
  const problems = [];
  if (/\r(?!\n)/.test(body)) problems.push('the description has a carriage return that is not part of a line ending');
  const lines = [];
  let fence = null;
  let inComment = false;
  body.replace(/\r\n/g, '\n').split('\n').forEach((raw, i) => {
    const where = `description line ${i + 1}`;
    const blankOut = () => lines.push({ text: ' '.repeat(raw.length), raw, fenced: false, comment: true });
    if (fence !== null) {
      if (fenceCloses(raw, fence)) fence = null;
      lines.push({ text: raw, raw, fenced: true, comment: false });
      return;
    }
    if (inComment) {
      if (raw.includes('--!>')) problems.push(`${where}: "--!>" ends an HTML comment early on GitHub`);
      const end = raw.indexOf('-->');
      if (end >= 0) {
        inComment = false;
        if (!isBlank(raw.slice(end + 3))) problems.push(`${where}: text after "-->" shows on GitHub; end the comment at the end of its line`);
      }
      blankOut();
      return;
    }
    if (COMMENT_START.test(raw)) {
      if (i > 0 && !isBlank(lines[i - 1].text)) problems.push(`${where}: an HTML comment starts after a blank line`);
      const body2 = raw.replace(COMMENT_START, '');
      if (/^-?>/.test(body2) || raw.includes('--!>')) problems.push(`${where}: write an HTML comment as "<!-- text -->"`);
      const end = body2.indexOf('-->');
      if (end < 0) inComment = true;
      else if (!isBlank(body2.slice(end + 3))) problems.push(`${where}: text after "-->" shows on GitHub; end the comment at the end of its line`);
      blankOut();
      return;
    }
    const opened = fenceOpen(raw);
    if (opened) {
      fence = opened;
      lines.push({ text: raw, raw, fenced: true, comment: false });
      return;
    }
    if (/^ {1,3}(`{3,}|~{3,})/.test(raw)) problems.push(`${where}: a code fence starts in the first column`);
    if (COMMENT_MARKS.test(outsideCode(raw))) problems.push(`${where}: an HTML comment goes on lines of its own, starting with "<!--" and ending with "-->"`);
    else if (hasHtml(raw)) problems.push(`${where}: HTML is not allowed in the description (only an HTML comment on lines of its own)`);
    lines.push({ text: raw, raw, fenced: false, comment: false });
  });
  if (inComment) problems.push('an HTML comment is never closed with "-->", so GitHub hides the rest of the description');
  return { lines, problems };
}

/** The description with every comment line turned into spaces, line breaks kept. */
export const stripComments = (body) => scanDescription(body).lines.map((l) => l.text).join('\n');

const atx = (line) => line.match(/^ {0,3}(#{1,6})(?:[ \t]+(.*?))?(?:[ \t]+#+)?[ \t]*$/);
const EXACT_HEADING = /^## Reviews[ \t]*$/;
/** Text that could pass for "Reviews" to a reader: the word anywhere, invisible characters, or a word mixing Latin with another script. */
const mayReadAsReviews = (text) => /review/i.test(text) || /\p{Cf}/u.test(text) || /(?=[^\s]*\p{Script=Latin})(?=[^\s]*[^\s\p{Script=Latin}\p{Script=Common}\p{Script=Inherited}])[^\s]+/u.test(text);

/**
 * Problems with the description as a whole: everything scanDescription finds, any heading that could
 * read as the record's other than the one exact `## Reviews` line, that line without a blank line (or
 * a comment line) above it, and any underlined (setext) heading, whose text the line reader cannot
 * see as one.
 */
export function checkDescription(body) {
  const { lines, problems } = scanDescription(body);
  for (let i = 0; i < lines.length; i += 1) {
    const { text, fenced, comment } = lines[i];
    if (fenced || comment) continue;
    const where = `description line ${i + 1}`;
    const h = atx(text);
    if (h && !EXACT_HEADING.test(text) && mayReadAsReviews(h[2] ?? '')) problems.push(`${where}: only the record's own heading may name reviews, and it must be exactly "## Reviews" (found "${text.trim()}")`);
    if (EXACT_HEADING.test(text) && i > 0 && !isBlank(lines[i - 1].text)) problems.push(`${where}: "## Reviews" comes after a blank line`);
    if (/^ {0,3}(=+|-+)[ \t]*$/.test(text) && i > 0 && !isBlank(lines[i - 1].text) && !lines[i - 1].fenced) {
      problems.push(`${where}: a line of "${text.trim()[0]}" under text makes that text a heading; put a blank line above it`);
    }
  }
  return problems;
}

/**
 * The `## Reviews` section: `text` as the check reads it (comment lines blank, line endings `\n`) and
 * `raw` as the description holds it, from the heading to the next level-one or level-two heading or
 * the end. `count` is how many exact `## Reviews` headings the description has.
 */
export function extractReviews(body) {
  const { lines } = scanDescription(body ?? '');
  let start = -1;
  let end = lines.length;
  let count = 0;
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].fenced || lines[i].comment) continue;
    if (EXACT_HEADING.test(lines[i].text)) {
      count += 1;
      if (start < 0) start = i;
      else if (end === lines.length) end = i;
    } else if (start >= 0 && end === lines.length && /^ {0,3}#{1,2}([ \t]|$)/.test(lines[i].text)) {
      end = i;
    }
  }
  if (start < 0) return { text: null, raw: null, count };
  const part = lines.slice(start, end);
  return { text: `${part.map((l) => l.text).join('\n')}\n`, raw: `${part.map((l) => l.raw).join('\n')}\n`, count };
}

/**
 * Table cells as GitHub splits them: a backslash and the character after it stay together (so `\|` is
 * a pipe in the cell and `\\|` ends the cell), the outer pipes are dropped and cells are trimmed.
 */
export function splitRow(line) {
  let s = line.trim();
  if (s.startsWith('|')) s = s.slice(1);
  const cells = [];
  let cur = '';
  for (let i = 0; i < s.length; i += 1) {
    if (s[i] === '\\' && i + 1 < s.length) {
      cur += s[i + 1] === '|' ? '|' : s[i] + s[i + 1];
      i += 1;
    } else if (s[i] === '|') {
      cells.push(cur.trim());
      cur = '';
    } else {
      cur += s[i];
    }
  }
  if (cur.trim() !== '' || !s.endsWith('|')) cells.push(cur.trim());
  return cells;
}

const isSeparator = (cells) => cells.length > 0 && cells.every((c) => /^:?-{3,}:?$/.test(c));
/** A table line: starts with `|` and ends with a `|` that no backslash escapes. */
const isTableLine = (line) => line.startsWith('|') && /(^|[^\\])(\\\\)*\|$/.test(line);
/** A cell's value with one pair of surrounding backticks taken off. */
const bare = (cell) => {
  const m = cell.match(/^`([^`]*)`$/);
  return (m ? m[1] : cell).trim();
};
const isDash = (cell) => ['-', '—', '–', ''].includes(bare(cell));
/**
 * A line that renders as an ordinary line of a paragraph or list: no indent, no heading, table, fence,
 * quote or HTML, no pipe that could make it a table row, and nothing that turns the line above it into a
 * heading or draws a rule.
 */
export const isPlainProse = (line) =>
  /^[^\s#|`~<>=]/.test(line) && !line.includes('|') && !/^([-*_])([ \t]*\1){2,}[ \t]*$/.test(line) && !/^[-+*][ \t]*$/.test(line) && !/^-+[ \t]*$/.test(line);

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
  if (at < 0) return { ok: false };
  const file = bare(v.slice(0, at).trim());
  const name = bare(v.slice(at + 2).trim());
  if (!safePath(file) || !TEST_FILE.test(file) || name.length === 0 || name.length > 200) return { ok: false };
  return { ok: true, value: { file, name } };
}

function parseFinding(cells, where, round, expected, problems) {
  const p = (msg) => problems.push(`${where}: ${msg}`);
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
    if (!t.ok) p(`a fixed finding names its test as "path :: test name", in a .rs, .mjs, .cjs, .js, .ts or .tsx file (found "${bare(testCell)}")`);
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
      else p(`Date must be a real date, YYYY-MM-DD (found "${v}")`);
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
 * Reads the section into rounds, findings and the closing open-issues line. Every line must be one of
 * the format's forms (documentation/REVIEWS_RECORD.md) or a plain sentence; anything else is a problem,
 * so the check fails closed rather than skipping what it cannot read.
 */
export function parseReviews(section) {
  const problems = [];
  const rounds = [];
  let openIssues = null;
  let openIssuesLines = 0;
  let round = null;
  let findingCount = 0;
  const lines = section.split('\n');
  if (lines.at(-1) === '') lines.pop();
  let i = 1; // line 0 is the heading
  while (i < lines.length) {
    const text = lines[i];
    const where = `Reviews line ${i + 1}`;
    if (isBlank(text)) {
      i += 1;
      continue;
    }
    const heading = text.match(/^### Round (\d+)[ \t]*$/);
    if (heading) {
      if (openIssuesLines > 0) problems.push(`${where}: the "Open issues:" line comes after the last round`);
      round = { number: Number(heading[1]), fields: new Set(), findings: [], findingsTable: false, noFindings: false, line: where };
      if (round.number !== rounds.length + 1) problems.push(`${where}: rounds are numbered from 1 in order; expected Round ${rounds.length + 1}, found Round ${round.number}`);
      rounds.push(round);
      i += 1;
      continue;
    }
    if (atx(text)) {
      problems.push(`${where}: unexpected heading "${text.trim()}"; each round's heading is "### Round N"`);
      round = null;
      i += 1;
      continue;
    }
    if (/^Open issues:/.test(text)) {
      openIssuesLines += 1;
      const list = text.slice('Open issues:'.length).trim().replace(/\.$/, '');
      if (/^none$/i.test(list)) openIssues = [];
      else if (/^#\d+(\s*,\s*#\d+)*$/.test(list)) openIssues = list.split(',').map((s) => Number(s.trim().slice(1)));
      else problems.push(`${where}: "Open issues:" lists issue numbers like "#12, #13" or says "none" (found "${list}")`);
      round = null;
      i += 1;
      continue;
    }
    if (/^No findings\.?[ \t]*$/.test(text)) {
      if (round) round.noFindings = true;
      else problems.push(`${where}: "No findings" outside a round`);
      i += 1;
      continue;
    }
    if (text.startsWith('|')) {
      // A table starts after a blank line or a heading and ends only at a blank line: on GitHub a
      // following line without pipes is still a row of the table.
      if (!isBlank(lines[i - 1]) && !/^#{1,6}[ \t]/.test(lines[i - 1])) problems.push(`${where}: a table starts after a blank line or a heading`);
      const block = [];
      let ragged = false;
      while (i < lines.length && !isBlank(lines[i])) {
        const row = lines[i].trimEnd();
        const rowWhere = `Reviews line ${i + 1}`;
        if (!isTableLine(row)) {
          problems.push(`${rowWhere}: every line of a table starts and ends with "|", and a blank line ends the table`);
          ragged = true;
        }
        block.push({ cells: splitRow(row), where: rowWhere });
        i += 1;
      }
      if (ragged) continue;
      if (!round) {
        problems.push(`${where}: a table outside a round`);
        continue;
      }
      if (block.length < 2 || !isSeparator(block[1].cells)) {
        problems.push(`${where}: a table needs a header row and a separator row`);
        continue;
      }
      const header = block[0].cells.map((c) => c.toLowerCase());
      if (block[1].cells.length !== header.length) problems.push(`${block[1].where}: the separator row has ${block[1].cells.length} cells and the header ${header.length}`);
      const rows = block.slice(2);
      for (const row of rows) {
        if (row.cells.length !== header.length) problems.push(`${row.where}: the header has ${header.length} cells and this row ${row.cells.length}`);
      }
      const fit = rows.filter((r) => r.cells.length === header.length);
      if (header.join('|') === 'field|value') {
        for (const row of fit) {
          const name = bare(row.cells[0]);
          if (round.fields.has(name)) problems.push(`${row.where}: field "${name}" given twice`);
          round.fields.add(name);
          parseField(name, row.cells[1], row.where, round, problems);
        }
      } else if (header.join('|') === FINDING_COLUMNS.join('|').toLowerCase()) {
        if (round.findingsTable) problems.push(`${where}: a round has one findings table`);
        round.findingsTable = true;
        findingCount += rows.length;
        for (const row of fit) round.findings.push(parseFinding(row.cells, row.where, round.number, round.findings.length + 1, problems));
      } else {
        problems.push(`${where}: unknown table; a round has a "Field | Value" table and a findings table with columns ${FINDING_COLUMNS.join(' | ')}`);
      }
      continue;
    }
    if (!isPlainProse(text)) problems.push(`${where}: not a round heading, table, "No findings.", "Open issues:" or plain sentence (found "${text.trim().slice(0, 60)}")`);
    i += 1; // a plain sentence is allowed and not checked
  }

  if (rounds.length === 0) problems.push('the Reviews section has no "### Round N" heading');
  if (rounds.length > LIMITS.rounds) problems.push(`more than ${LIMITS.rounds} rounds`);
  if (findingCount > LIMITS.findings) problems.push(`more than ${LIMITS.findings} findings`);
  for (const r of rounds) {
    for (const name of FIELDS) if (!r.fields.has(name)) problems.push(`Round ${r.number}: the "Field | Value" table has no ${name} row`);
    if (!r.findingsTable && !r.noFindings) problems.push(`Round ${r.number}: a round lists its findings in a table, or says "No findings."`);
    if (r.findingsTable && r.noFindings) problems.push(`Round ${r.number}: says "No findings." but lists findings`);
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

/**
 * Source code with its comments turned into spaces (line breaks kept), so a commented-out test does
 * not count. Strings are kept: in a script `'`, `"` and `` ` `` open one, in Rust only `"` does (a
 * `'` there may start a lifetime), and Rust block comments nest.
 */
export function stripCodeComments(source, rust) {
  const quotes = rust ? '"' : '\'"`';
  let out = '';
  let i = 0;
  const blank = (text) => text.replace(/[^\n]/g, ' ');
  while (i < source.length) {
    const c = source[i];
    const char = rust && c === "'" ? source.slice(i).match(/^'(?:\\.[^']{0,9}|[^\\'\n])'/) : null;
    if (char) {
      out += char[0];
      i += char[0].length;
    } else if (quotes.includes(c)) {
      let j = i + 1;
      while (j < source.length && source[j] !== c && !(c !== '`' && source[j] === '\n')) j += source[j] === '\\' ? 2 : 1;
      out += source.slice(i, j + 1);
      i = j + 1;
    } else if (c === '/' && source[i + 1] === '/') {
      let j = source.indexOf('\n', i);
      if (j < 0) j = source.length;
      out += blank(source.slice(i, j));
      i = j;
    } else if (c === '/' && source[i + 1] === '*') {
      let depth = 1;
      let j = i + 2;
      while (j < source.length && depth > 0) {
        if (source[j] === '*' && source[j + 1] === '/') {
          depth -= 1;
          j += 2;
        } else if (rust && source[j] === '/' && source[j + 1] === '*') {
          depth += 1;
          j += 2;
        } else j += 1;
      }
      out += blank(source.slice(i, j));
      i = j;
    } else {
      out += c;
      i += 1;
    }
  }
  return out;
}

/**
 * Whether the file defines a test of that name, comments aside: in Rust a `fn` under a `#[test]` (or
 * `#[tokio::test]`) attribute at the start of a line, in a script a `test(` or `it(` call whose first
 * argument is that name in quotes.
 */
export function definesTest(file, source, name) {
  const n = escapeRegExp(name);
  if (file.endsWith('.rs')) {
    const code = stripCodeComments(source, true);
    const between = String.raw`(?:\s|#\[[^\]\n]*\])*`;
    return new RegExp(String.raw`^[ \t]*#\[(?:\w+::)*test(?:\([^)\n]*\))?\]${between}(?:pub(?:\([^)\n]*\))?\s+)?(?:async\s+)?fn\s+${n}\s*[<(]`, 'm').test(code);
  }
  if (/\.(m?js|cjs|ts|tsx)$/.test(file)) return new RegExp(`\\b(test|it)\\s*\\(\\s*(['"\`])${n}\\2`).test(stripCodeComments(source, false));
  return false;
}

/** Whether a title marks a bug-fix pull request (AGENTS.md §3). */
export const isBugFix = (title) => new RegExp(`^\\((${BUG_FIX_TAGS.join('|')})\\) `).test(title ?? '');

async function checkIssue(gh, n, tag, problems) {
  const issue = await gh.issue(n);
  if (!issue) problems.push(`${tag}: issue #${n} does not exist`);
  else if (issue.pull_request) problems.push(`${tag}: #${n} is a pull request, not an issue`);
  else return issue;
  return null;
}

/**
 * Checks a parsed record against the pull request on GitHub. `gh` is the API (makeGitHub);
 * `pr` is `{ number, headSha, title }`. Returns `{ problems, notes }`; any problem fails the check.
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
  const bugFix = isBugFix(pr.title);
  if (!prSet.has(head)) problems.push(`the head ${head.slice(0, 7)} is not among the pull request's commits`);

  /** A pull request commit by full SHA or unique prefix; reports and returns null otherwise. */
  const prCommit = (sha, what) => {
    const hits = commits.filter((c) => c.startsWith(sha));
    if (hits.length === 1) return hits[0];
    problems.push(hits.length === 0 ? `${what}: ${sha} is not a commit of this pull request` : `${what}: ${sha} matches more than one commit of this pull request`);
    return null;
  };

  const covered = new Set();
  let previousTo = null;
  for (const r of parsed.rounds) {
    const label = `Round ${r.number}`;
    let to = null;
    let from = null;
    if (r.commits) {
      to = prCommit(r.commits.to, `${label} Commits`);
      const hits = commits.filter((c) => c.startsWith(r.commits.from));
      if (hits.length > 1) problems.push(`${label} Commits: ${r.commits.from} matches more than one commit of this pull request`);
      else if (hits.length === 1) from = hits[0];
      else {
        // The start may be outside the pull request (its base), but it must be a commit the head
        // descends from, named by its own SHA (not a branch or tag that looks like one).
        const base = await gh.commit(r.commits.from);
        if (!base || !base.startsWith(r.commits.from)) problems.push(`${label} Commits: ${r.commits.from} is not a commit in this repository`);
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
      // Rounds follow on from each other: each starts where the one before it ended.
      if (r.number > 1 && from && previousTo && from !== previousTo) problems.push(`${label} Commits: starts at ${r.commits.from}, but Round ${r.number - 1} ended at ${previousTo.slice(0, 7)}; each round starts where the last one ended`);
    }
    previousTo = to;
    if (r.ci) {
      const sha = prCommit(r.ci.sha, `${label} CI`);
      const run = await gh.run(r.ci.id);
      if (!run) problems.push(`${label} CI: run ${r.ci.id} does not exist in this repository`);
      else {
        if (workflowPath(run) !== CI_WORKFLOW || run.event !== 'pull_request') problems.push(`${label} CI: run ${r.ci.id} is ${workflowPath(run) || 'an unknown workflow'} on ${run.event}, not the build and test pipeline (${CI_WORKFLOW}) on pull_request`);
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
          if (source === null) problems.push(`${tag}: ${f.where.path} is not a file at ${to.slice(0, 7)}`);
          else if (countLines(source) < f.where.to) problems.push(`${tag}: ${f.where.path} has ${countLines(source)} lines at ${to.slice(0, 7)}, so line ${f.where.to} does not exist`);
        }
      }
      if (f.status === 'fixed') {
        const fix = f.fix ? prCommit(f.fix, `${tag} Fix`) : null;
        // A fix comes after the commits the round reviewed; one inside or before them cannot be the fix.
        if (fix && to) {
          const order = await gh.compare(to, fix);
          if (!order || order.status !== 'ahead') problems.push(`${tag} Fix: ${f.fix} does not come after the round's last commit ${r.commits.to}`);
        }
        if (f.test) {
          const source = await gh.fileAt(f.test.file, head);
          if (source === null) problems.push(`${tag}: test file ${f.test.file} is not a file at the head ${head.slice(0, 7)}`);
          else if (!definesTest(f.test.file, source, f.test.name)) problems.push(`${tag}: ${f.test.file} defines no test "${f.test.name}" at the head ${head.slice(0, 7)}`);
        }
      } else if (f.status === 'filed') {
        if (f.issue !== null) {
          const issue = await checkIssue(gh, f.issue, tag, problems);
          if (issue && issue.state !== 'closed' && !parsed.openIssues.includes(f.issue)) problems.push(`${tag}: #${f.issue} is open but not listed in "Open issues:"`);
        }
        if (f.severity !== 'minor' || bugFix) notes.push(`${tag}: a ${f.severity} finding was filed as #${f.issue} instead of fixed here; only the maintainer can decide that`);
      } else if (f.status === 'open') {
        if (bugFix) problems.push(`${tag}: a ${f.severity} finding is still open, and a bug-fix pull request fixes every finding (AGENTS.md §3)`);
        else if (f.severity === 'minor') notes.push(`${tag}: a minor finding is still open`);
        else problems.push(`${tag}: a ${f.severity} finding is still open`);
      }
    }
  }
  for (const n of parsed.openIssues) {
    const issue = await checkIssue(gh, n, 'Open issues', problems);
    if (issue && issue.state !== 'open') problems.push(`Open issues: #${n} is ${issue.state}, not open`);
  }

  const missing = commits.filter((c) => !covered.has(c));
  if (missing.length > 0 && parsed.rounds.length > 0) {
    problems.push(`no round covers ${missing.length} commit(s) of this pull request: ${missing.map((c) => c.slice(0, 7)).join(', ')}`);
  }

  // The head's CI is judged last, and waited for only when the record holds.
  if (problems.length === 0 && parsed.problems.length === 0) await waitForCi();
  problems.push(...judgeHeadCi(await gh.workflowRuns(head), await gh.checkRuns(head), head).problems);
  return { problems, notes };
}

/**
 * The head's CI: the newest run of each Actions workflow, by its file (so another workflow cannot
 * stand in for the build by reusing a job name), and the newest check run of each other app and name.
 * Each expected workflow must have run on the pull request, and everything must have finished green.
 */
export function judgeHeadCi(workflowRuns, checkRuns, head) {
  const problems = [];
  const at = `CI on the head ${head.slice(0, 7)}`;
  const byPath = new Map();
  for (const run of workflowRuns) {
    const path = workflowPath(run);
    if (path === SELF_WORKFLOW) continue;
    const seen = byPath.get(path);
    if (!seen || run.id > seen.id) byPath.set(path, run);
  }
  for (const expected of EXPECTED_WORKFLOWS) {
    const run = byPath.get(expected);
    if (!run) problems.push(`${at}: ${expected} has not run`);
    else if (run.event !== 'pull_request') problems.push(`${at}: the newest run of ${expected} is a ${run.event} run, not the pull request's`);
  }
  const others = new Map();
  for (const run of checkRuns) {
    if (run.app?.slug === 'github-actions') continue; // judged above, by workflow file
    const key = `${run.app?.slug ?? 'unknown app'}/${run.name}`;
    const seen = others.get(key);
    if (!seen || run.id > seen.id) others.set(key, run);
  }
  let pending = 0;
  const judge = (name, run) => {
    if (run.status !== 'completed') {
      problems.push(`${at}: ${name} has not finished (${run.status})`);
      pending += 1;
    } else if (!OK_CONCLUSIONS.has(run.conclusion)) problems.push(`${at}: ${name} concluded ${run.conclusion}`);
  };
  for (const [path, run] of byPath) judge(path, run);
  for (const [key, run] of others) judge(key, run);
  return { problems, done: pending === 0 && EXPECTED_WORKFLOWS.every((w) => byPath.has(w)) };
}

/** Waits until the head's CI has finished (judgeHeadCi's `done`), looking every `everyMs`, for at most `minutes`. */
export function ciWaiter(gh, headSha, minutes, { now = Date.now, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), everyMs = 60_000 } = {}) {
  return async () => {
    const deadline = now() + minutes * 60_000;
    for (;;) {
      gh.forgetCi();
      if (judgeHeadCi(await gh.workflowRuns(headSha), await gh.checkRuns(headSha), headSha).done) return true;
      if (now() >= deadline) return false;
      await sleep(everyMs);
    }
  };
}

// ---------------------------------------------------------------- snapshot and report

const sha256 = (text) => crypto.createHash('sha256').update(text, 'utf8').digest('hex');

/** A fence one backtick longer than any run of backticks in the text, so the text cannot close it. */
export function fenceFor(text) {
  const longest = Math.max(2, ...[...text.matchAll(/`+/g)].map((m) => m[0].length));
  return '`'.repeat(longest + 1);
}

/** The SHA-256 of a text (over its UTF-8 bytes) and a fence that holds it. */
export function snapshot(text) {
  return { sha256: sha256(text), fence: fenceFor(text) };
}

/**
 * The snapshot job: from the event that started the run, with no API call, the description's SHA-256,
 * its Reviews section's SHA-256 and text, and on an edit the hashes of the version it replaced.
 */
export function snapshotEvent(event) {
  const pull = event.pull_request ?? {};
  const body = pull.body ?? '';
  const { text: section, raw } = extractReviews(body);
  const action = String(event.action ?? '').replace(/[^a-z_]/g, '');
  const headSha = String(pull.head?.sha ?? '').replace(/[^0-9a-f]/g, '');
  const out = [`## Reviews record snapshot: pull request #${Number(pull.number)}`, '', `Event: ${action}, head \`${headSha}\``, '', `Description SHA-256: \`${sha256(body)}\``, ''];
  if (section === null) out.push('The description has no `## Reviews` section.', '');
  else {
    const s = snapshot(raw);
    out.push(
      `Reviews section SHA-256: \`${s.sha256}\` as written, \`${sha256(section)}\` as checked (HTML comments blanked)`,
      '',
      `${s.fence}text`,
      raw.slice(0, -1),
      s.fence,
      '',
    );
  }
  const before = event.changes?.body?.from;
  if (typeof before === 'string') {
    const prev = extractReviews(before).raw;
    out.push(`This edit replaced a description with SHA-256 \`${sha256(before)}\`${prev === null ? ' and no Reviews section' : `, whose Reviews section had SHA-256 \`${sha256(prev)}\``}.`, '');
  }
  return out.join('\n');
}

/** The verdict, for the log and the job summary. Untrusted text only ever sits inside a fence. */
export function report({ pr, section, problems, notes }) {
  const verdict = problems.length === 0 ? 'PASS: the Reviews record matches GitHub.' : `FAIL: ${problems.length} problem(s) in the Reviews record.`;
  const out = [`## Reviews record check: pull request #${pr.number}`, '', `Head: \`${pr.headSha}\``, '', `**${verdict}**`, ''];
  const block = (title, items) => {
    if (items.length === 0) return;
    const body = items.map((p) => `- ${p}`).join('\n');
    const fence = fenceFor(body);
    out.push(`### ${title}`, '', fence, body, fence, '');
  };
  block('Problems', problems);
  block('Notes', notes);
  out.push(section === null ? 'The description has no `## Reviews` section.' : `Reviews section SHA-256 as checked: \`${sha256(section)}\``, '');
  return out.join('\n');
}

/** Prints text that may hold untrusted words, with workflow commands switched off around it. */
export function printSafely(text, { write = (s) => process.stdout.write(s), actions = Boolean(process.env.GITHUB_ACTIONS), token = crypto.randomBytes(16).toString('hex') } = {}) {
  if (actions) write(`::stop-commands::${token}\n`);
  write(`${text}\n`);
  if (actions) write(`::${token}::\n`);
}

// ---------------------------------------------------------------- GitHub REST client

/** A small REST client with a cache. Only GET requests; every path part taken from the description is encoded. */
export function makeGitHub({ token, repo, fetchImpl = fetch, apiUrl = 'https://api.github.com' }) {
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo ?? '')) throw new Error('GITHUB_REPOSITORY must be owner/name');
  const cache = new Map();
  let calls = 0;
  const request = async (path, accept, counted) => {
    if (counted) {
      calls += 1;
      if (calls > LIMITS.apiCalls) throw new Error(`more than ${LIMITS.apiCalls} API calls; the record is too large to check`);
    }
    return fetchImpl(`${apiUrl}/repos/${repo}${path}`, {
      method: 'GET',
      headers: { Accept: accept, Authorization: `Bearer ${token}`, 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'aegis-win-verify-reviews' },
    });
  };
  const get = async (path, { counted = true } = {}) => {
    if (cache.has(path)) return cache.get(path);
    const res = await request(path, 'application/vnd.github+json', counted);
    let value;
    if (res.status === 404 || res.status === 422) value = null;
    else if (!res.ok) throw new Error(`GitHub answered ${res.status} for ${path}`);
    else value = await res.json();
    cache.set(path, value);
    return value;
  };
  const enc = encodeURIComponent;
  return {
    get calls() {
      return calls;
    },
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
    /** A file's text at a full SHA; null when there is no such path or it is not a file (a directory, a link, a submodule). */
    async fileAt(path, sha) {
      if (!safePath(path) || !FULL_SHA.test(sha)) return null;
      const url = `/contents/${path.split('/').map(enc).join('/')}?ref=${enc(sha)}`;
      const meta = await get(url);
      if (!meta || Array.isArray(meta) || meta.type !== 'file') return null;
      if (meta.encoding === 'base64') return Buffer.from(meta.content, 'base64').toString('utf8');
      const key = `raw:${url}`;
      if (!cache.has(key)) {
        // Over 1 MB the JSON carries no content; the raw media type gives the file itself.
        const res = await request(url, 'application/vnd.github.raw', true);
        if (!res.ok) throw new Error(`GitHub answered ${res.status} for ${url}`);
        cache.set(key, await res.text());
      }
      return cache.get(key);
    },
    async run(id) {
      if (!/^\d+$/.test(String(id))) return null;
      return get(`/actions/runs/${enc(id)}`);
    },
    async workflowRuns(sha) {
      const r = (await get(`/actions/runs?head_sha=${enc(sha)}&per_page=100`, { counted: false })) ?? { workflow_runs: [] };
      return r.workflow_runs;
    },
    async checkRuns(sha) {
      const all = [];
      for (let page = 1; page <= 5; page += 1) {
        const r = (await get(`/commits/${enc(sha)}/check-runs?per_page=100&page=${page}`, { counted: false })) ?? { check_runs: [] };
        all.push(...r.check_runs);
        if (r.check_runs.length < 100) break;
      }
      return all;
    },
    async issue(n) {
      return get(`/issues/${enc(n)}`);
    },
    /** Drops cached CI answers, so a wait sees new results. */
    forgetCi() {
      for (const key of [...cache.keys()]) if (key.includes('/check-runs?') || key.startsWith('/actions/runs?')) cache.delete(key);
    },
  };
}

/** Checks one pull request. `body` and `title` stand in for the live ones (CI passes the event's). */
export async function checkPullRequest({ gh, number, body, title, waitMinutes = 0, waiterOptions }) {
  const pull = await gh.pull(number);
  if (!pull) throw new Error(`pull request #${number} not found`);
  const pr = { number: pull.number, headSha: pull.head.sha, title: title ?? pull.title };
  const text = body ?? pull.body ?? '';
  const problems = [];
  if (Buffer.byteLength(text, 'utf8') > LIMITS.bodyBytes) {
    problems.push(`the description is larger than ${LIMITS.bodyBytes} bytes`);
    return { pr, section: null, problems, notes: [] };
  }
  problems.push(...checkDescription(text));
  const { text: section, count } = extractReviews(text);
  if (count > 1) problems.push('the description has more than one "## Reviews" section');
  if (section === null) {
    problems.push('the description has no "## Reviews" section, so no review is recorded');
    return { pr, section, problems, notes: [] };
  }
  const parsed = parseReviews(section);
  parsed.problems.unshift(...problems.splice(0));
  problems.push(...parsed.problems);
  const verified = await verifyReviews(parsed, pr, gh, { waitForCi: ciWaiter(gh, pr.headSha, waitMinutes, waiterOptions) });
  problems.push(...verified.problems);
  return { pr, section, problems, notes: verified.notes };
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
  const event = process.env.GITHUB_EVENT_PATH ? JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8')) : null;

  if (args.includes('--snapshot')) {
    if (!event?.pull_request) throw new Error('--snapshot reads the pull request event (GITHUB_EVENT_PATH)');
    const text = snapshotEvent(event);
    appendSummary(text);
    printSafely(text);
    return;
  }

  const live = opt('--pr');
  const number = live ?? event?.pull_request?.number;
  if (!/^\d+$/.test(String(number ?? ''))) {
    console.error('Usage: node scripts/verify-reviews.mjs [--snapshot] | [--pr <number> [--body-file <path>]]');
    process.exit(2);
  }
  const fromEvent = live === undefined && event?.pull_request;
  const bodyFile = opt('--body-file');
  const gh = makeGitHub({ token: process.env.GITHUB_TOKEN, repo: process.env.GITHUB_REPOSITORY });
  const result = await checkPullRequest({
    gh,
    number: Number(number),
    body: bodyFile ? fs.readFileSync(bodyFile, 'utf8') : fromEvent ? event.pull_request.body ?? '' : undefined,
    title: fromEvent ? event.pull_request.title : undefined,
    waitMinutes: Number(process.env.REVIEWS_CI_WAIT_MINUTES ?? 0),
  });
  const text = report(result);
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
