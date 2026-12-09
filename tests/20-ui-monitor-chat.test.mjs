// Behaviour test: runs the real monitor screen (src/ui/monitors.ts, bundled
// with esbuild) against a fake DOM and scripted tool results, then clicks
// through the "Describe a monitor to the AI" chat.
//
// Regression for issue #142: when the AI request failed, every press of
// "Ask the AI" (or "Send answers") added the owner's words to the chat log
// again, and the start form had no way to clear the log.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { installFakeDom } from './helpers/fake-dom.mjs';

const root = path.resolve(import.meta.dirname, '..');

let ui;
async function loadUi() {
  if (ui) return ui;
  const bundle = await build({
    entryPoints: [path.join(root, 'src/ui/monitors.ts')],
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'browser',
    loader: { '.css': 'empty' },
    logLevel: 'silent',
  });
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-monitors-')), 'monitors.mjs');
  fs.writeFileSync(file, bundle.outputFiles[0].text);
  ui = await import(pathToFileURL(file).href);
  return ui;
}

async function settle() {
  for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
}

const llmBroke = { code: 'LLM_FAILED', message: 'LLM request to 127.0.0.1 failed: the connection broke while the answer was arriving (error decoding response body).' };
const questions = { status: 'questions', questions: [{ text: 'Which game?', choices: [] }], dropped: [], round: 1, maxRounds: 3, note: '', sentTo: {}, nextSendGoesTo: { host: '127.0.0.1', offLan: false } };

/**
 * Opens the monitor screen with chat results taken in order from `script`
 * (each `{ ok: true, value }` or `{ ok: false, error }`), and records every
 * chat call.
 */
async function openChat(script) {
  installFakeDom();
  const { monitorPanel, forgetMonitorPanel } = await loadUi();
  forgetMonitorPanel();
  const calls = [];
  const deps = {
    tool: (id) => ({ id, name: id }),
    run: async (toolId, args) => {
      if (!toolId.startsWith('monitor_chat_')) return { ok: true, value: { monitors: [], maxMonitors: 20, loadError: null, note: '' } };
      calls.push({ toolId, args });
      if (toolId === 'monitor_chat_cancel') return { ok: true, value: { cancelled: true } };
      const next = script.shift();
      assert.ok(next, `an unexpected ${toolId} call`);
      return typeof next === 'function' ? next() : next;
    },
    peek: async () => null,
    llmDestination: () => ({ host: '127.0.0.1', offLan: false }),
  };
  const panel = monitorPanel(deps);
  await settle();
  const card = panel.querySelectorAll('section').find((s) => s.querySelector('h3')?.textContent === 'Describe a monitor to the AI');
  assert.ok(card, 'the chat card is shown');
  const button = (label) => {
    const b = card.querySelectorAll('button').find((x) => x.textContent === label);
    assert.ok(b, `the chat shows a "${label}" button (buttons: ${card.querySelectorAll('button').map((x) => x.textContent).join(', ')})`);
    return b;
  };
  const chatLines = () => card.querySelectorAll('.chat-line').map((l) => l.textContent);
  const errors = () => card.querySelectorAll('.notice.error').map((e) => e.textContent);
  const ask = async (text) => {
    card.querySelector('#chat-request').value = text;
    button('Ask the AI').click();
    await settle();
  };
  return { card, calls, button, chatLines, errors, ask };
}

test('a failed AI request shows the request once, and retrying does not add it again', async () => {
  let release;
  const slow = new Promise((r) => (release = r));
  const chat = await openChat([() => slow.then(() => ({ ok: false, error: llmBroke })), { ok: false, error: llmBroke }, { ok: true, value: questions }]);

  await chat.ask('my computer crashed while playing a game');
  assert.deepEqual(chat.chatLines(), ['You: my computer crashed while playing a game'], 'the request is shown while the AI works on it');
  release();
  await settle();

  assert.deepEqual(chat.chatLines(), ['You: my computer crashed while playing a game'], 'the failed request is in the log once');
  assert.deepEqual(chat.errors(), [llmBroke.message], 'the failure is shown once');
  assert.ok(!chat.card.querySelector('#chat-request'), 'the start form is gone: the backend already has the request');

  chat.button('Try again').click();
  await settle();
  assert.deepEqual(chat.calls.at(-1), { toolId: 'monitor_chat_reply', args: {} }, 'Try again runs the AI turn again without resending anything');
  assert.deepEqual(chat.chatLines(), ['You: my computer crashed while playing a game'], 'a second failure adds nothing to the log');
  assert.deepEqual(chat.errors(), [llmBroke.message], 'and still shows one error');

  chat.button('Try again').click();
  await settle();
  assert.deepEqual(chat.chatLines(), ['You: my computer crashed while playing a game'], 'the answer that finally comes adds nothing either');
  assert.deepEqual(chat.errors(), [], 'the error is cleared once the AI answers');
  assert.ok(chat.card.querySelector('#chat-answer-0'), 'the question round is shown');
  assert.equal(chat.calls.filter((c) => c.toolId === 'monitor_chat_start').length, 1, 'the request was sent once');
});

test('after a failed AI request the owner can end the conversation and start over', async () => {
  const chat = await openChat([{ ok: false, error: llmBroke }]);
  await chat.ask('watch my game');

  chat.button('End conversation').click();
  await settle();
  assert.equal(chat.calls.at(-1).toolId, 'monitor_chat_cancel', 'the backend forgets the conversation');
  assert.deepEqual(chat.chatLines(), [], 'the log is cleared');
  assert.deepEqual(chat.errors(), [], 'and so is the error');
  assert.ok(chat.card.querySelector('#chat-request'), 'the start form is back');
});

test('a request the backend refuses is taken back out of the log', async () => {
  const refused = { code: 'INVALID_ARGUMENTS', message: 'keep the description under 1000 characters' };
  const chat = await openChat([{ ok: false, error: refused }, { ok: false, error: refused }]);
  await chat.ask('too long');
  await chat.ask('too long');
  assert.deepEqual(chat.chatLines(), [], 'nothing the backend did not take is in the log');
  assert.deepEqual(chat.errors(), [refused.message], 'the reason is shown once');
  assert.ok(chat.card.querySelector('#chat-request'), 'the start form stays so the request can be changed');
});

test('answers whose AI turn fails are shown once, and Try again does not resend them', async () => {
  const chat = await openChat([{ ok: true, value: questions }, { ok: false, error: llmBroke }, { ok: false, error: llmBroke }]);
  await chat.ask('my game freezes');
  chat.card.querySelector('#chat-answer-0').value = 'Global Rescue';
  chat.button('Send answers').click();
  await settle();

  const expected = ['You: my game freezes', 'AI asked: Which game?', 'You: Global Rescue'];
  assert.deepEqual(chat.chatLines(), expected, 'the answers the backend recorded are in the log once');
  assert.deepEqual(chat.calls.at(-1), { toolId: 'monitor_chat_reply', args: { answers: ['Global Rescue'] } });

  chat.button('Try again').click();
  await settle();
  assert.deepEqual(chat.calls.at(-1), { toolId: 'monitor_chat_reply', args: {} }, 'the retry sends no answers (the backend keeps the first ones)');
  assert.deepEqual(chat.chatLines(), expected, 'and adds nothing to the log');
});

// The backend checks the LLM settings and the Off-LAN grant before it takes a
// step, so each of these refusals leaves the step to be sent again: the
// owner's words are taken back out of the log and the same form stays up.
const preflightRefusals = [
  { code: 'LLM_NOT_CONFIGURED', message: 'Set an LLM endpoint and model in the LLM tab first.' },
  { code: 'INVALID_ARGUMENTS', message: 'Off-LAN LLM endpoints must use https:// so diagnostics are not sent in clear text.' },
  { code: 'OFF_LAN_TRUST_REQUIRED', message: "Plugin 'usage-monitor' needs your permission before it sends diagnostics to api.example.com, which is outside your LAN." },
];
const appsAsk = { status: 'requestRunningApps', consent: 'Let the AI see running app names?', reason: 'To find the game.', note: '', sentTo: {}, nextSendGoesTo: { host: '127.0.0.1', offLan: false } };

for (const refusal of preflightRefusals) {
  test(`a step refused with ${refusal.code} is not kept, and the same step can be sent again`, async () => {
    const chat = await openChat([
      { ok: false, error: refusal },
      { ok: true, value: questions },
      { ok: false, error: refusal },
      { ok: true, value: appsAsk },
      { ok: false, error: refusal },
      { ok: true, value: questions },
    ]);

    await chat.ask('watch my game');
    assert.deepEqual(chat.chatLines(), [], 'the refused request is not in the log');
    assert.deepEqual(chat.errors(), [refusal.message]);
    assert.ok(chat.card.querySelector('#chat-request'), 'the start form stays');
    await chat.ask('watch my game');
    assert.deepEqual(chat.chatLines(), ['You: watch my game']);

    chat.card.querySelector('#chat-answer-0').value = 'first';
    chat.button('Send answers').click();
    await settle();
    assert.deepEqual(chat.chatLines(), ['You: watch my game'], 'the refused answers are not in the log');
    assert.ok(chat.card.querySelector('#chat-answer-0'), 'the questions stay so the answers can be sent again');
    chat.card.querySelector('#chat-answer-0').value = 'second';
    chat.button('Send answers').click();
    await settle();
    assert.deepEqual(chat.calls.at(-1), { toolId: 'monitor_chat_reply', args: { answers: ['second'] } }, 'the answers are sent again');
    assert.deepEqual(chat.chatLines(), ['You: watch my game', 'AI asked: Which game?', 'You: second']);

    chat.button('Yes, share app names').click();
    await settle();
    assert.deepEqual(chat.chatLines().at(-1), 'You: second', 'the refused yes is not in the log');
    chat.button('No').click();
    await settle();
    assert.deepEqual(chat.calls.at(-1), { toolId: 'monitor_chat_reply', args: { shareRunningApps: false } }, 'the owner can still say no');
    assert.deepEqual(chat.chatLines().at(-1), 'You: Declined to share app names.');
    assert.deepEqual(chat.errors(), [], 'the error is cleared once a step goes through');
  });
}

test('after a failed AI request the retry step still says where the next reply goes', async () => {
  const chat = await openChat([{ ok: false, error: llmBroke }, { ok: false, error: llmBroke }, { ok: true, value: questions }, { ok: false, error: llmBroke }]);
  const destination = 'Your next reply goes to 127.0.0.1, on your local network.';
  const shown = () => chat.card.querySelectorAll('.hint').map((p) => p.textContent).includes(destination);
  await chat.ask('watch my game');
  assert.ok(chat.button('Try again') && shown(), 'after a failed request');
  chat.button('Try again').click();
  await settle();
  assert.ok(chat.button('Try again') && shown(), 'after a failed retry');
  chat.button('Try again').click();
  await settle();
  chat.button('Send answers').click();
  await settle();
  assert.ok(chat.button('Try again') && shown(), 'after failed answers');
});
