import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

const require = createRequire(import.meta.url);
const modulePath = process.env.TH_PLAYWRIGHT_MODULE;
const { chromium } = require(modulePath || 'playwright');
const { expect } = require(modulePath ? path.join(modulePath, 'test.js') : 'playwright/test');
const origin = process.env.TH_VIEWER_TEST_URL || 'http://127.0.0.1:8035';
const output = process.argv[2];
const original = (await readFile(new URL(
  '../outputs/benchmark_210/benchmark-210-evidence-20261130-v15/results.jsonl', import.meta.url), 'utf8'))
  .trim().split(/\r?\n/).map(JSON.parse);
const readPair = (q, b) => original.find(row => row.question_id === q && row.branch === b);

const browser = await chromium.launch({ headless: true });
try {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const calls = [], errors = [];
  await context.route('**/*', route => {
    const req = route.request();
    const url = new URL(req.url());
    calls.push({ path: url.pathname, method: req.method(), remote: url.origin !== origin });
    return url.origin === origin ? route.continue() : route.abort();
  });
  const page = await context.newPage();
  page.on('pageerror', err => errors.push({ url: page.url(), stack: err.stack || err.message }));
  const go = route => page.goto(origin + route, { waitUntil: 'domcontentloaded' });
  const pane = page.getByTestId('benchmark-answer-pane');
  const graph = page.getByTestId('graph-pane');
  const search = page.getByRole('searchbox', { name: 'Tìm câu hỏi' });
  const waitPair = async (qid, branch) => {
    await expect(pane).toHaveAttribute('data-question-id', qid);
    await expect(pane).toHaveAttribute('data-branch', branch);
    await expect(pane).toHaveAttribute('aria-busy', 'false');
  };
  const expectAnswer = async (qid, branch) => {
    await waitPair(qid, branch);
    const answer = readPair(qid, branch).actual_answer;
    const parsed = JSON.parse(answer.replace(/^\s*```(?:json)?\s*|\s*```\s*$/gi, ''));
    await expect(page.getByTestId('benchmark-direct-answer')).toContainText(parsed.direct_answer.trim());
    await page.getByText('Câu trả lời đầy đủ', { exact: true }).click();
    assert.equal(await page.getByTestId('benchmark-raw-answer').textContent(), answer);
    await expect(page.getByTestId('evidence-unit').first()).toBeVisible();
  };

  await go('/results');
  await expect(search).toBeVisible();
  await expect(page.locator('details[data-group="AUTH"]')).not.toHaveAttribute('open', '');
  await expect(page.locator('[data-question]')).toHaveCount(210);
  const netGroup = page.locator('details[data-group="NET"]');
  const netType = netGroup.locator('.question-group').first();
  await netGroup.locator(':scope > summary').click();
  await netType.locator(':scope > summary').click();
  await search.fill('AUTH-005');
  const match = page.locator('[data-question="AUTH-005"]');
  await expect(match).toBeVisible();
  await expect(page.locator('#match-count')).toHaveText('1/210 câu');
  await match.getByRole('link', { name: 'Xem RAG', exact: true }).click();
  await expectAnswer('AUTH-005', 'rag');
  await expect(graph).toHaveAttribute('data-element-count', '0');
  await expect(page.getByTestId('graph-empty')).toBeVisible();
  const boxes = await Promise.all(['#evidence-pane', '#graph-pane', '#chat-pane'].map(id => page.locator(id).boundingBox()));
  assert.ok(boxes[0].x < boxes[1].x && boxes[1].x < boxes[2].x && boxes.every(box => box.width > 200));
  await page.getByRole('button', { name: 'GraphRAG', exact: true }).click();
  await waitPair('AUTH-005', 'graphrag');
  await expect(page.getByTestId('benchmark-no-response')).toHaveText('Vượt giới hạn ngữ cảnh – không có phản hồi LLM');
  await expect(page.getByTestId('benchmark-preflight-evidence')).toBeVisible();
  await expect(page.getByTestId('benchmark-raw-answer')).toHaveCount(0);
  assert.ok(Number(await graph.getAttribute('data-element-count')) > 0);
  await page.reload({ waitUntil: 'domcontentloaded' });
  await waitPair('AUTH-005', 'graphrag');
  await expect(page.getByTestId('benchmark-no-response')).toBeVisible();
  await page.getByRole('link', { name: /Danh mục 210 câu/ }).click();
  await expect(search).toHaveValue('AUTH-005');
  await expect(match).toBeVisible();
  await search.fill('');
  await expect(netGroup).toHaveJSProperty('open', true);
  await expect(netType).toHaveJSProperty('open', true);
  await search.fill(readPair('NET-001', 'rag').question.split(/\s+/).slice(0, 7).join(' '));
  await expect(page.locator('[data-question="NET-001"]')).toBeVisible();
  if (output) await page.screenshot({ path: path.join(output, 'catalog_search.png') });

  await go('/view/PS-004/rag');
  await expectAnswer('PS-004', 'rag');
  await expect(page.getByTestId('benchmark-validator-failed')).toBeVisible();
  await page.getByRole('button', { name: 'GraphRAG', exact: true }).click();
  await expectAnswer('PS-004', 'graphrag');
  assert.ok(Number(await graph.getAttribute('data-element-count')) > 0);
  await page.getByLabel('Đổi câu hỏi').selectOption('NET-001');
  await expectAnswer('NET-001', 'graphrag');
  if (output) await page.screenshot({ path: path.join(output, 'dashboard_three_columns.png') });
  await page.getByRole('button', { name: 'RAG', exact: true }).click();
  await expectAnswer('NET-001', 'rag');
  await expect(graph).toHaveAttribute('data-element-count', '0');
  await expect(page.getByTestId('graph-canvas')).toHaveCount(0);
  await go('/view/PS-DIRECT/graphrag');
  await expect(page).toHaveURL(origin + '/results');
  await expect(search).toBeVisible();
  await expect(page.locator('#catalog')).not.toContainText('PS-DIRECT');
  assert.deepEqual(errors, []);
  assert.ok(calls.every(req => !req.remote && req.method === 'GET' &&
    !/^\/(study|live-results)\//.test(req.path) && !['/experimental-api/hunt', '/experimental-api/recent', '/experimental-api/fixture'].includes(req.path)));
  const result = { status: 'passed', browser: browser.version(), cases: [
    'collapsed group code and question text search', 'RAG/GraphRAG toggle and question switch',
    'reload and catalog state restored', 'old bookmark redirects', 'unchanged rejected answer',
    'context budget stop and evidence', 'three columns visible', 'no old or provider requests',
  ] };
  if (output) await writeFile(path.join(output, 'browser_check.json'), JSON.stringify(result, null, 2) + '\n');
  console.log(JSON.stringify(result));
} finally {
  await browser.close();
}
