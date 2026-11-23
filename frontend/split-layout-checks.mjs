/** No browser or provider: exercise production drag listeners with EventTarget doubles. */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import ts from 'typescript';

const load = async path => {
  const source = readFileSync(new URL(path, import.meta.url), 'utf8');
  const { outputText } = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2020 } });
  return import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`);
};
const { columnPixels, resizeColumns, settingsPixels, startPaneDrag, DEFAULT_COLUMNS, DEFAULT_SETTINGS_RATIO, COLUMN_MINIMUMS } = await load('./src/splitLayout.ts');
const checks = [];
const check = (name, fn) => { fn(); checks.push(name); };
const near = (a, b) => assert(Math.abs(a - b) < 1e-7, `${a} != ${b}`);
const pointer = (type, x, y, id = 1) => Object.assign(new Event(type, { cancelable: true }), { clientX: x, clientY: y, pointerId: id, button: 0, isPrimary: true });
function environment() {
  const view = new EventTarget();
  const classes = new Set();
  const root = { style: { cursor: 'auto', userSelect: 'text' }, classList: { add: x => classes.add(x), remove: x => classes.delete(x) } };
  const handle = new EventTarget();
  let captured = null;
  Object.assign(handle, { ownerDocument: { defaultView: view, documentElement: root },
    setPointerCapture: id => { captured = id; }, hasPointerCapture: id => captured === id,
    releasePointerCapture: () => { captured = null; } });
  return { view, root, handle, classes, captured: () => captured };
}

check('Both vertical dividers change adjacent real pixel widths and preserve the third pane', () => {
  for (const divider of [0, 1]) for (const delta of [-80, 90]) {
    const start = columnPixels(DEFAULT_COLUMNS, 1400);
    const actual = columnPixels(resizeColumns(start, divider, delta), 1400);
    near(actual[divider], start[divider] + delta);
    near(actual[divider + 1], start[divider + 1] - delta);
    near(actual[2 - divider * 2], start[2 - divider * 2]);
  }
});
check('Extreme drags preserve all column minima and total width at small/large viewport sizes', () => {
  for (const available of [0, 500, 820, 1000, 1800]) for (const divider of [0, 1]) for (const delta of [-10000, 10000]) {
    const start = columnPixels(DEFAULT_COLUMNS, available);
    const actual = columnPixels(resizeColumns(start, divider, delta), available);
    actual.forEach((size, i) => assert(size >= COLUMN_MINIMUMS[i] - 1e-7));
    near(actual.reduce((a, b) => a + b), Math.max(820, available));
  }
});
check('Horizontal drag upward enlarges answers; downward enlarges settings, bounded to 108/120px', () => {
  const height = 600;
  const start = settingsPixels(DEFAULT_SETTINGS_RATIO, height);
  near(settingsPixels((start - 70) / height, height), start - 70);
  near(settingsPixels((start + 70) / height, height), start + 70);
  near(settingsPixels(-100, height), 108);
  near(settingsPixels(100, height), height - 120);
});
check('Stored ratios reproduce the same dimensions and scale proportionally with room available', () => {
  const saved = resizeColumns(columnPixels(DEFAULT_COLUMNS, 1400), 0, 100);
  const first = columnPixels(saved, 1400);
  const second = columnPixels(saved, 1800);
  saved.forEach((ratio, i) => { near(first[i] / 1400, ratio); near(second[i] / 1800, ratio); });
  near(settingsPixels(0.52, 600) / 600, settingsPixels(0.52, 800) / 800);
  near(columnPixels(DEFAULT_COLUMNS, 1400)[0] / 1400, 0.25);
});
check('Production pointer listeners drive both vertical dividers and the horizontal divider', () => {
  for (const divider of [0, 1, 'chat']) {
    const env = environment();
    const start = columnPixels(DEFAULT_COLUMNS, 1400);
    let actual = null;
    let ended = 0;
    const horizontal = divider === 'chat';
    const down = pointer('pointerdown', 400, 300);
    startPaneDrag(env.handle, down, horizontal ? 'horizontal' : 'vertical', delta => {
      actual = horizontal ? settingsPixels((240 + delta) / 600, 600) : columnPixels(resizeColumns(start, divider, delta), 1400);
    }, () => ended++);
    assert(down.defaultPrevented);
    assert.equal(env.captured(), 1);
    assert.equal(env.root.style.cursor, horizontal ? 'row-resize' : 'col-resize');
    assert.equal(env.root.style.userSelect, 'none');
    assert(env.classes.has('resizing-panes'));
    env.view.dispatchEvent(pointer('pointermove', 450, 240, 2));
    assert.equal(actual, null, 'Ignore a different pointer');
    const move = pointer('pointermove', 450, 240);
    env.view.dispatchEvent(move);
    assert(move.defaultPrevented);
    if (horizontal) near(actual, 180); else near(actual[divider], start[divider] + 50);
    env.view.dispatchEvent(pointer('pointerup', 450, 240));
    assert.equal(ended, 1);
    assert.equal(env.captured(), null);
    assert.equal(env.root.style.cursor, 'auto');
    assert.equal(env.root.style.userSelect, 'text');
    assert.equal(env.classes.size, 0);
    const completed = actual;
    env.view.dispatchEvent(pointer('pointermove', 999, 999));
    assert.equal(actual, completed, 'Listeners removed after release');
  }
});
check('Cancel, capture loss, window blur, Escape and unmount cleanup restore selection/cursor once', () => {
  for (const end of ['pointercancel', 'lostpointercapture', 'blur', 'Escape', 'unmount']) {
    const env = environment();
    let ended = 0;
    const finish = startPaneDrag(env.handle, pointer('pointerdown', 0, 0), 'vertical', () => {}, () => ended++);
    if (end === 'unmount') finish();
    else if (end === 'Escape') env.view.dispatchEvent(Object.assign(new Event('keydown'), { key: 'Escape' }));
    else (end === 'lostpointercapture' ? env.handle : env.view).dispatchEvent(pointer(end, 0, 0));
    finish();
    assert.equal(ended, 1);
    assert.equal(env.root.style.userSelect, 'text');
    assert.equal(env.root.style.cursor, 'auto');
    assert.equal(env.classes.size, 0);
  }
});
const { observeGraphResize } = await load('./src/graphResize.ts');
check('Graph ResizeObserver coalesces callbacks, preserves viewport and cancels on unmount', () => {
  let notify, observed, disconnected = false, next = 0;
  const frames = new Map();
  globalThis.ResizeObserver = class { constructor(callback) { notify = callback; } observe(el) { observed = el; } disconnect() { disconnected = true; } };
  globalThis.requestAnimationFrame = callback => { frames.set(++next, callback); return next; };
  globalThis.cancelAnimationFrame = id => frames.delete(id);
  let resizes = 0, fits = 0;
  const element = {};
  const stop = observeGraphResize(element, { resize: () => resizes++, fit: (_, padding) => { assert.equal(padding, 25); fits++; } });
  assert.equal(observed, element);
  notify(); notify(); notify();
  assert.equal(frames.size, 1);
  const [id, callback] = frames.entries().next().value; frames.delete(id); callback();
  assert.equal(resizes, 1); assert.equal(fits, 0);
  notify(); stop();
  assert(disconnected); assert.equal(frames.size, 0);
});
console.log(JSON.stringify({ passed: true, checks, browser_drag_verified: false, llm_requests: 0 }, null, 2));
