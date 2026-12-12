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
const COMMENT_START = /^<!--/;
const COMMENT_MARKS = /<!--|-->|--!>/;
// A quote line with nothing after its markers. Only spaces may sit between markers: GitHub expands a
// tab to its tab stop, so ">" then a tab and more spaces can leave the next ">" indented as code.
const EMPTY_QUOTE = /^ {0,3}>(?: {0,4}>)*[ \t]*$/;
const THEMATIC = /^ {0,3}([*_])(?:[ \t]*\1){2,}[ \t]*$/;
const LIST_ITEM = /^ {0,3}(?:[-+*]|\d{1,9}[.)])(?:[ \t]|$)/;
/** A list item that can interrupt a paragraph: a bullet with text, or an item numbered 1 with text. */
const INTERRUPTS = /^ {0,3}(?:[-+*]|0{0,8}1[.)])[ \t]+\S/;

/** A line's text outside code spans, read as GitHub reads it: a backslash escapes the next character. */
/**
 * The code spans in a text, as `[open, close, n]` (the opening run at `open`, the closing run of `n`
 * backticks at `close`), read left to right as GitHub reads them: a backslash outside code escapes the
 * next character, and a run of backticks opens a span only if a later run of exactly as many closes
 * it. Linear: the next run of each length is found from an index of all runs.
 */
function codeSpans(text) {
  const byLength = new Map();
  for (const m of text.matchAll(/`+/g)) {
    const list = byLength.get(m[0].length) ?? [];
    list.push(m.index);
    byLength.set(m[0].length, list);
  }
  const next = new Map();
  const spans = [];
  let i = 0;
  while (i < text.length) {
    if (text[i] === '\\') {
      i += 2;
      continue;
    }
    if (text[i] !== '`') {
      i += 1;
      continue;
    }
    let n = 0;
    while (text[i + n] === '`') n += 1;
    const list = byLength.get(n) ?? [];
    let k = next.get(n) ?? 0;
    while (k < list.length && list[k] < i + n) k += 1;
    next.set(n, k);
    if (k < list.length) {
      spans.push([i, list[k], n]);
      i = list[k] + n;
    } else i += n;
  }
  return spans;
}

/** A text with its code spans, and every escaped character outside them, turned into spaces. */
export function outsideCode(line) {
  let out = '';
  let at = 0;
  const plain = (to) => {
    const part = line.slice(at, to);
    out += part.replace(/\\[\s\S]/g, '  ');
  };
  for (const [open, close, n] of codeSpans(line)) {
    plain(open);
    out += ' '.repeat(close + n - open);
    at = close + n;
  }
  plain(line.length);
  return out;
}

const AUTOLINK = /<[A-Za-z][A-Za-z0-9+.-]{1,31}:[^\s<>]*>|<[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*>/g;
const AUTOLINK_AT = new RegExp(AUTOLINK.source, 'y');
/** Whether text outside code has a `<` that starts HTML: one followed by a letter, `!`, `/` or `?` that is not an autolink. */
const htmlIn = (text) => {
  const plain = outsideCode(text);
  for (let i = plain.indexOf('<'); i >= 0; i = plain.indexOf('<', i + 1)) {
    if (!/[A-Za-z!/?]/.test(plain[i + 1] ?? '')) continue;
    AUTOLINK_AT.lastIndex = i;
    if (!AUTOLINK_AT.test(plain)) return true;
  }
  return false;
};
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
    if (/^ {1,3}(`{3,}|~{3,})/.test(raw) || /^[ \t]*(?:[-+*]|\d{1,9}[.)]|>)[ \t]*(`{3,}|~{3,})/.test(raw)) problems.push(`${where}: a code fence starts in the first column, on a line of its own`);
    if (/^[ \t]+<!--/.test(raw)) problems.push(`${where}: an HTML comment starts in the first column`);
    else if (COMMENT_MARKS.test(outsideCode(raw))) problems.push(`${where}: an HTML comment goes on lines of its own, starting with "<!--" and ending with "-->" (write an arrow like "-->" in backticks)`);
    else if (hasHtml(raw)) problems.push(`${where}: HTML is not allowed in the description, only an HTML comment on lines of its own (write text like "Result<T, E>" in backticks)`);
    lines.push({ text: raw, raw, fenced: false, comment: false });
  });
  if (inComment) problems.push('an HTML comment is never closed with "-->", so GitHub hides the rest of the description');
  // A code span can run onto the next line of its paragraph, and where GitHub starts a new paragraph
  // (at a list item or a quote line, say) decides which backticks pair up. That choice matters only
  // after a line whose backticks do not all pair up on the line itself: a line whose backticks all pair
  // reads the same however the lines around it are grouped, so each such line was already read alone
  // above. So within a block of lines that nothing but a blank line, fence, comment, heading or thematic
  // break ends, a line that leaves a backtick open may not be followed, on it or after it, by
  // "<" or a comment mark. This refuses some descriptions GitHub would show as written, never the
  // other way round.
  let start = -1;
  const flush = (end) => {
    if (start < 0) return;
    const part = lines.slice(start, end);
    const open = part.findIndex((l) => outsideCode(l.text).includes('`'));
    if (part.length > 1 && open >= 0 && part.slice(open).some((l) => /<|-->|--!>/.test(l.text))) {
      problems.push(`description lines ${start + 1}-${end}: line ${start + open + 1} leaves a backtick open, so a code span may run on to the next lines, and GitHub may pair the backticks of these lines differently from how they read; with "<" or a comment mark after it, close each code span on its own line (or escape the backtick) or put a blank line after line ${start + open + 1}`);
    }
    start = -1;
  };
  lines.forEach((l, k) => {
    // A table does not end a block here: whether GitHub starts one depends on how it splits the cells
    // and on whether the line above is lazy text of a list item or quote, so its lines are read on.
    const breaks = l.fenced || l.comment || isBlank(l.text) || EMPTY_QUOTE.test(l.text) || atx(l.text) || THEMATIC.test(l.text);
    if (breaks) flush(k);
    else if (start < 0) start = k;
  });
  flush(lines.length);
  return { lines, problems };
}

/** The description with every comment line turned into spaces, line breaks kept. */
export const stripComments = (body) => scanDescription(body).lines.map((l) => l.text).join('\n');

const atx = (line) => line.match(/^ {0,3}(#{1,6})(?:[ \t]+(.*?))?(?:[ \t]+#+)?[ \t]*$/);
const EXACT_HEADING = /^## Reviews[ \t]*$/;
/** Text that could pass for "Reviews" to a reader: the word anywhere, invisible characters, or a word mixing Latin with another script. */
const INVISIBLE_ALL = /[\p{Cf}\p{Default_Ignorable_Code_Point}\p{M}]/gu;
const mayReadAsReviews = (text) => {
  // Read as a reader sees it: compatibility forms folded, invisible, combining and variation characters dropped.
  const shown = text.normalize('NFKC').replace(INVISIBLE_ALL, '');
  return /\breview/i.test(shown) || /(?=[^\s]*\p{Script=Latin})(?=[^\s]*[^\s\p{Script=Latin}\p{Script=Common}\p{Script=Inherited}])[^\s]+/u.test(shown);
};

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
    // Markers and indentation go first: a heading in a nested list item or a quote is still shown as one.
    const h = atx(text.replace(/^(?:[ \t]*(?:(?:[-+*]|\d{1,9}[.)])[ \t]+|>[ \t]?))+/, '').trimStart());
    if (h && !EXACT_HEADING.test(text) && mayReadAsReviews(h[2] ?? '')) problems.push(`${where}: only the record's own heading may name reviews, and it must be exactly "## Reviews" (found "${text.trim()}")`);
    if (EXACT_HEADING.test(text) && i > 0 && !isBlank(lines[i - 1].text)) problems.push(`${where}: "## Reviews" comes after a blank line`);
    // Markers and indentation go first here too: an underline in a quote or a nested list item makes a heading there.
    const inner = (t) => t.replace(/^(?:[ \t]*(?:(?:[-+*]|\d{1,9}[.)])[ \t]+|>[ \t]?))+/, '').trimStart();
    if (/^(=+|-+)[ \t]*$/.test(inner(text)) && i > 0 && !isBlank(inner(lines[i - 1].text)) && !lines[i - 1].fenced && !lines[i - 1].comment) {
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
  /^[^\s#|`~<>=]/.test(line) &&
  !/^(?:[-+*]|\d{1,9}[.)])[ \t]+[#|`~<>]/.test(line) && !line.includes('|') && !/^([-*_])([ \t]*\1){2,}[ \t]*$/.test(line) && !/^[-+*][ \t]*$/.test(line) && !/^-+[ \t]*$/.test(line);

// ---------------------------------------------------------------- What GitHub itself shows
//
// The line reader above cannot follow every way Markdown renders. So the check also reads GitHub's own
// rendering of the description (the pull request's `body_html`) and compares the Reviews section there,
// block by block and cell by cell, with the section it parsed. A section that GitHub hides, shows
// somewhere else, or shows with other values fails.

const CLOSES_P = new Set(['address', 'article', 'aside', 'blockquote', 'details', 'dialog', 'div', 'dl', 'fieldset', 'figure', 'footer', 'form', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'header', 'hr', 'main', 'menu', 'nav', 'ol', 'p', 'pre', 'section', 'summary', 'table', 'ul']);
const VOID = new Set(['area', 'br', 'col', 'hr', 'img', 'input', 'meta', 'link', 'source', 'wbr']);
const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };
const decode = (s) =>
  s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
    if (e[0] === '#') {
      const code = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : m;
    }
    return ENTITIES[e.toLowerCase()] ?? m;
  });

/** GitHub's rendered HTML as a tree of `{ tag, cls, children }` and text strings. */
export function parseHtml(html) {
  const root = { tag: '#root', cls: '', children: [] };
  const stack = [root];
  const TOKEN = /<!--[\s\S]*?-->|<(\/?)([A-Za-z][A-Za-z0-9-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>|[^<]+|</g;
  for (const m of html.matchAll(TOKEN)) {
    const top = stack.at(-1);
    if (m[0].startsWith('<!--')) continue;
    if (m[2] === undefined) {
      top.children.push(decode(m[0]));
      continue;
    }
    const tag = m[2].toLowerCase();
    if (m[1]) {
      const at = stack.findLastIndex((n) => n.tag === tag);
      if (at > 0) stack.length = at;
      continue;
    }
    const cls = (m[3].match(/\bclass\s*=\s*"([^"]*)"/i) ?? [])[1] ?? '';
    // As a browser does: a block element closes an open paragraph, so it cannot hide inside one.
    if (CLOSES_P.has(tag)) {
      const at = stack.findLastIndex((n) => n.tag === 'p');
      if (at > 0) stack.length = at;
    }
    const node = { tag, cls, children: [] };
    stack.at(-1).children.push(node);
    if (!VOID.has(tag) && !m[3].trimEnd().endsWith('/')) stack.push(node);
  }
  return root;
}

/** The text a reader sees in a node: no heading anchors or icons. */
export function textOf(node) {
  if (typeof node === 'string') return node;
  if (node.tag === 'svg' || /\banchor\b/.test(node.cls)) return '';
  return node.children.map(textOf).join('');
}

/** Wrappers GitHub puts around a block, which a reader does not see. */
const isWrapper = (n) => typeof n !== 'string' && (n.tag === 'markdown-accessiblity-table' || n.tag === 'markdown-accessibility-table' || (n.tag === 'div' && /\bmarkdown-heading\b/.test(n.cls)));
const topBlocks = (root) => root.children.flatMap((n) => (isWrapper(n) ? n.children : [n])).filter((n) => typeof n !== 'string' || n.trim() !== '');
const HEADING = /^h[1-6]$/;
const walk = (node, visit, depth = 0) => {
  if (typeof node === 'string') return;
  visit(node, depth);
  for (const c of node.children) walk(c, visit, depth + (isWrapper(node) || node.tag === '#root' ? 0 : 1));
};

/** Heading text reduced to what a reader takes in: compatibility forms folded, invisible characters gone. */
const readable = (text) => text.normalize('NFKC').replace(INVISIBLE_ALL, '').replace(/\s+/g, ' ').trim();
const INLINE = new Set(['a', 'b', 'br', 'code', 'del', 'em', 'g-emoji', 'i', 'kbd', 's', 'span', 'strong', 'sub', 'sup', 'tt']);
const TABLE_PARTS = new Set(['table', 'thead', 'tbody', 'tr', 'th', 'td']);

/** Markdown text as a reader sees it, for comparing: code spans lose their backticks; other markup stays and so would not match. */
const plainText = (md) => {
  let out = '';
  let at = 0;
  for (const [open, close, n] of codeSpans(md)) {
    const inner = md.slice(open + n, close);
    out += md.slice(at, open) + (/^ .* $/s.test(inner) && inner.trim() !== '' ? inner.slice(1, -1) : inner);
    at = close + n;
  }
  return (out + md.slice(at)).trim();
};

/** The blocks of the section as the check read it: headings, tables (rows of cells) and paragraphs. */
function readBlocks(section) {
  const lines = section.split('\n');
  const blocks = [];
  let i = 1;
  while (i < lines.length) {
    if (isBlank(lines[i])) {
      i += 1;
      continue;
    }
    const line = i + 1;
    const h = atx(lines[i]);
    if (h) {
      blocks.push({ kind: `h${h[1].length}`, text: plainText(h[2] ?? ''), line });
      i += 1;
      continue;
    }
    const group = [];
    // A paragraph ends where a list that can interrupt it starts; a list or table runs to the blank line.
    while (i < lines.length && !isBlank(lines[i]) && !atx(lines[i]) && !(group.length > 0 && !group[0].startsWith('|') && !LIST_ITEM.test(group[0]) && INTERRUPTS.test(lines[i]))) group.push(lines[i++]);
    if (group[0].startsWith('|')) {
      blocks.push({ kind: 'table', rows: group.filter((_, k) => k !== 1).map((r) => splitRow(r).map(plainText)), line });
    } else if (/^([-+*]|\d{1,9}[.)])([ \t]|$)/.test(group[0])) {
      blocks.push({ kind: 'list', line });
    } else blocks.push({ kind: 'p', text: plainText(group.join(' ')), line });
  }
  return blocks;
}

/** Cell and line text compared the way GitHub may write it: spaces collapsed, commit SHAs cut to 7, ranges with two dots. */
const sameText = (shown, read) => {
  const norm = (s) => s.replace(/\s+/g, ' ').trim().replace(/\b([0-9a-f]{7})[0-9a-f]{1,33}\b/g, '$1').replace(/\.{3}/g, '..');
  return norm(shown) === norm(read);
};

/**
 * Problems with GitHub's rendering of the description (`html`, its `body_html`) against the section the
 * check parsed. Every heading in the rendering that reads as the record's must be the one top-level
 * `<h2>Reviews</h2>`, every heading must be in plain letters, and the blocks under it must match.
 */
export function checkRendered(html, section) {
  const problems = [];
  const root = parseHtml(html ?? '');
  const tops = topBlocks(root);
  walk(root, (n, depth) => {
    if (!HEADING.test(n.tag)) return;
    const text = readable(textOf(n));
    const isRecord = n.tag === 'h2' && text === 'Reviews' && depth === 0;
    if (!isRecord && /\breview/i.test(text)) problems.push(`GitHub shows a heading "${text}" that could pass for the record's; only the one "## Reviews" heading may name reviews`);
    if (/[^\p{ASCII}]/u.test(text.replace(/[^\p{L}]/gu, ''))) problems.push(`GitHub shows a heading "${text}" with letters outside plain ASCII; a heading in another script can pass for "Reviews", so headings are written in plain letters`);
  });
  const starts = tops.flatMap((n, k) => (typeof n !== 'string' && n.tag === 'h2' && readable(textOf(n)) === 'Reviews' ? [k] : []));
  if (starts.length !== 1) {
    problems.push(starts.length === 0 ? 'GitHub does not show a "Reviews" heading at the top level of the description, so the record the check read is hidden or nested' : 'GitHub shows more than one "Reviews" heading');
    return problems;
  }
  const shown = [];
  for (const n of tops.slice(starts[0] + 1)) {
    if (typeof n === 'string') {
      shown.push({ kind: 'text', text: n });
      continue;
    }
    if (n.tag === 'h1' || n.tag === 'h2') break;
    if (n.tag === 'table') {
      const rows = [];
      walk(n, (r) => {
        if (r.tag === 'tr') rows.push(r.children.filter((c) => typeof c !== 'string' && (c.tag === 'td' || c.tag === 'th')).map((c) => textOf(c).trim()));
      });
      shown.push({ kind: 'table', rows, node: n });
    } else if (n.tag === 'ul' || n.tag === 'ol') shown.push({ kind: 'list', node: n });
    else shown.push({ kind: n.tag, text: textOf(n).trim(), node: n });
  }
  for (const b of shown) {
    if (!b.node) continue;
    walk(b.node, (d, depth) => {
      if (depth === 0) return;
      if (HEADING.test(d.tag)) problems.push(`GitHub shows a heading inside a ${b.kind} in the Reviews section`);
      else if (!INLINE.has(d.tag) && !TABLE_PARTS.has(d.tag) && !['li', 'p', 'input'].includes(d.tag)) problems.push(`GitHub shows <${d.tag}> in the Reviews section; only headings, tables, paragraphs and lists one level deep are allowed there`);
    });
  }
  const read = readBlocks(section);
  const n = Math.max(read.length, shown.length);
  for (let k = 0; k < n; k += 1) {
    const r = read[k];
    const s = shown[k];
    const where = r ? `Reviews line ${r.line}` : 'the end of the Reviews section';
    if (!r || !s || r.kind !== s.kind) {
      problems.push(`${where}: GitHub shows ${s ? (s.kind === 'text' ? 'loose text' : `a ${s.kind}`) : 'nothing'} where the check read ${r ? `a ${r.kind}` : 'nothing'}`);
      return problems;
    }
    if (r.kind === 'table') {
      if (r.rows.length !== s.rows.length) problems.push(`${where}: GitHub shows a table of ${s.rows.length} rows where the check read ${r.rows.length}`);
      r.rows.forEach((cells, y) => {
        const got = s.rows[y] ?? [];
        if (cells.length !== got.length) problems.push(`${where}: row ${y + 1} has ${got.length} cells on GitHub and ${cells.length} as read`);
        else cells.forEach((c, x) => !sameText(got[x], c) && problems.push(`${where}: row ${y + 1}, cell ${x + 1} shows "${got[x]}" on GitHub but reads "${c}"`));
      });
    } else if (r.kind !== 'list' && !sameText(s.text, r.text) && (/^h/.test(r.kind) || /^(Open issues:|No findings)/.test(r.text))) {
      problems.push(`${where}: GitHub shows "${s.text}" where the check read "${r.text}"`);
    }
  }
  return problems;
}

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
    const alone = (isBlank(lines[i - 1]) || /^#{1,6}[ \t]/.test(lines[i - 1])) && isBlank(lines[i + 1]);
    if (/^(Open issues:|No findings\.?[ \t]*$)/.test(text) && !alone) problems.push(`${where}: "${text.trim()}" stands alone, with a blank line above and below it, so GitHub shows it as its own line`);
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
        } else if (row.includes('\\\\|')) {
          problems.push(`${rowWhere}: a backslash before a "\\|" in a cell splits differently on GitHub; leave it out`);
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
 * Source code with its line and block comments turned into spaces (line breaks kept), so a
 * commented-out test does not count. In a script `'`, `"` and `` ` `` open a string, which is kept
 * (a test's name is in one); a regular expression literal is not recognised. In Rust `"…"` and raw
 * strings run across lines and are blanked too, `'x'` is a character, and block comments nest.
 */
export function stripCodeComments(source, rust) {
  const quotes = rust ? '"' : '\'"`';
  let out = '';
  let i = 0;
  const blank = (text) => text.replace(/[^\n]/g, ' ');
  while (i < source.length) {
    const c = source[i];
    const char = rust && c === "'" ? source.slice(i).match(/^'(?:\\.[^']{0,9}|[^\\'\n])'/) : null;
    const raw = rust && (c === 'r' || c === 'b') ? source.slice(i, i + 300).match(/^b?r(#*)"/) : null;
    if (char) {
      out += char[0];
      i += char[0].length;
    } else if (raw && !/\w/.test(source[i - 1] ?? '')) {
      // A Rust raw string: r"…", r#"…"#, with no escapes.
      const end = source.indexOf(`"${raw[1]}`, i + raw[0].length);
      const stop = end < 0 ? source.length : end + 1 + raw[1].length;
      out += blank(source.slice(i, stop));
      i = stop;
    } else if (quotes.includes(c)) {
      // Rust and template strings run across lines; a script's '…' or "…" ends at the line.
      const multiline = rust || c === '`';
      let j = i + 1;
      while (j < source.length && source[j] !== c && !(!multiline && source[j] === '\n')) j += source[j] === '\\' ? 2 : 1;
      // Rust test names are never in strings, so a Rust string is blanked; a script's is kept.
      out += rust ? blank(source.slice(i, j + 1)) : source.slice(i, j + 1);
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
    // Find each `fn name(` first, then read back over its qualifiers and attributes, so the work stays
    // linear in the file's size however many tests it has.
    const before = /(?:^|\n)[ \t]*((?:#\[[^\]\n]*\]\s*)+)(?:pub(?:\([^)\n]*\))?\s+)?(?:async\s+)?$/;
    for (const m of code.matchAll(new RegExp(String.raw`\bfn\s+${n}\s*[<(]`, 'g'))) {
      const head = code.slice(Math.max(0, m.index - 2000), m.index).match(before);
      if (head && /#\[(?:\w+::)*test(?:\([^)\n]*\))?\]/.test(head[1])) return true;
    }
    return false;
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
  const getAs = async (path, accept) => {
    const res = await request(path, accept, true);
    if (res.status === 404 || res.status === 422) return null;
    if (!res.ok) throw new Error(`GitHub answered ${res.status} for ${path}`);
    return res.json();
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
    /** The description and GitHub's own HTML rendering of it, read together and never cached. */
    async rendered(n) {
      const pull = await getAs(`/pulls/${enc(n)}`, 'application/vnd.github.full+json');
      return pull && { body: pull.body ?? '', body_html: pull.body_html ?? '' };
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
export async function checkPullRequest({ gh, number, body, title, waitMinutes = 0, waiterOptions, rendered = true }) {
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
  const notes = [];
  if (rendered) {
    // GitHub's rendering of the description now; it must be the same description the check read.
    const view = await gh.rendered(number);
    if (!view || typeof view.body_html !== 'string') problems.push('GitHub did not return its rendering of the description');
    else if ((view.body ?? '').replace(/\r\n/g, '\n') !== text.replace(/\r\n/g, '\n')) problems.push('the description changed after this check started; the check of the newer version is the one that counts');
    else problems.push(...checkRendered(view.body_html, section));
  }
  const verified = await verifyReviews(parsed, pr, gh, { waitForCi: ciWaiter(gh, pr.headSha, waitMinutes, waiterOptions) });
  problems.push(...verified.problems);
  return { pr, section, problems, notes: [...notes, ...verified.notes] };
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
    rendered: !bodyFile,
  });
  if (bodyFile) result.notes.unshift("GitHub's rendering was not compared, because the description was read from a file");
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
