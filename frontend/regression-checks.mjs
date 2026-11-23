/** Self-contained regressions against production modules; all responses are synthetic. */
import assert from 'node:assert/strict';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const root = dirname(fileURLToPath(import.meta.url));
const server = await createServer({ root, configFile: false, optimizeDeps: { noDiscovery: true, include: [] },
  server: { middlewareMode: true, hmr: false }, appType: 'custom' });
const originalFetch = globalThis.fetch;
Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: { getItem: () => null } });
const checks = [];
const check = async (name, fn) => { await fn(); checks.push(name); };
const request = { query: '[SYNTHETIC] Query', scenario_id: 'mshta-powershell', branch: 'rag' };
const fixture = overrides => ({ request, outcome: 'accepted_draft', result: { fallback_used: false, llm_http_attempts: 0 },
  validation: { status: 'passed' }, report: { direct_answer: '[SYNTHETIC] Draft only' },
  configuration: { mode: 'experimental_offline_demo' }, provenance: { mode: 'synthetic_fixture' },
  human_review_required: true, ...overrides });
const response = (payload, status = 200) => ({ ok: status >= 200 && status < 300, status, json: async () => payload });
try {
  const api = await server.ssrLoadModule('/src/experimentalDashboard.ts');
  const { acceptedExperimentalDraft, experimentalStatus } = await server.ssrLoadModule('/src/experimentalState.ts');
  const { ExperimentalResult } = await server.ssrLoadModule('/src/components/ExperimentalResult.tsx');
  const { App } = await server.ssrLoadModule('/src/App.tsx');
  const { ChatPanel } = await server.ssrLoadModule('/src/components/ChatPanel.tsx');
  const render = value => renderToStaticMarkup(React.createElement(ExperimentalResult, { response: value }));
  const calls = [];
  let config = { mode: 'experimental_offline_demo' };
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    return response(url.includes('/config') ? config : fixture());
  };
  api.selectArtifactProfile('fixture');
  await check('Free question uses the same explicit profile for config and hunt', async () => {
    await api.runExperimental(request, false, () => {});
    assert.deepEqual(calls.map(c => c.url), ['/experimental-api/config?profile=fixture', '/experimental-api/hunt?profile=fixture']);
    assert.deepEqual(JSON.parse(calls[1].init.body), request);
  });
  await check('Live requires explicit selection and never silently submits a hunt', async () => {
    config = { mode: 'experimental_live_demo' }; calls.length = 0;
    await assert.rejects(api.runExperimental(request, false, () => {}), /Chưa gửi hunt/);
    assert.equal(calls.length, 1);
    await api.runExperimental(request, true, () => {});
    assert.equal(calls.at(-1).url, '/experimental-api/hunt?profile=fixture');
  });
  await check('Replay-only profile never submits fresh retrieval or generation', async () => {
    config = { mode: 'historical_replay_only' }; calls.length = 0;
    await assert.rejects(api.runExperimental(request, true, () => {}), /chỉ cho phép saved replay/);
    assert.equal(calls.length, 1);
  });
  await check('Changing profile while config is pending cancels submission', async () => {
    let complete;
    calls.length = 0;
    globalThis.fetch = async (url, init) => { calls.push({ url, init }); return new Promise(resolve => { complete = resolve; }); };
    const pending = api.runExperimental(request, true, () => assert.fail('stale config applied'));
    api.selectArtifactProfile('new-profile');
    complete(response({ mode: 'experimental_live_demo' }));
    await assert.rejects(pending, /artifacts đã đổi/);
    assert.equal(calls.length, 1);
  });
  await check('507 preserves diagnostic, attempt accounting and stopped session; never accepts a report', async () => {
    const failure = fixture({ outcome: 'persistence_error',
      result: { outcome: 'persistence_error', computed_outcome: 'accepted_draft', llm_http_attempts: 1, fallback_used: false },
      diagnostic: { status: 'passed', synthetic: true },
      configuration: { mode: 'experimental_live_demo', llm_http_attempts: 1, stopped_reason: 'persistence_error' } });
    globalThis.fetch = async url => url.includes('/config') ? response({ mode: 'experimental_live_demo' }) : response(failure, 507);
    const value = await api.runExperimental(request, true, () => {});
    assert.equal(value.report, null);
    assert.equal(value.result.llm_http_attempts, 1);
    assert.equal(value.configuration.stopped_reason, 'persistence_error');
    assert.deepEqual(value.diagnostic, failure.diagnostic);
    assert.equal(acceptedExperimentalDraft(value), false);
    const html = render(value);
    assert.match(html, /Persistence error \(507\)/);
    assert.match(html, /computed_outcome/);
    assert.match(html, /Tải diagnostic JSON/);
    assert.doesNotMatch(html, /data-testid="accepted-answer"/);
  });
  await check('Malformed/non-persistence 507 stays an HTTP error', async () => {
    for (const failure of [null, {}, fixture(), fixture({ outcome: 'persistence_error', configuration: null })]) {
      globalThis.fetch = async url => url.includes('/config') ? response({ mode: 'experimental_offline_demo' }) : response(failure, 507);
      await assert.rejects(api.runExperimental(request, false, () => {}), /HTTP 507/);
    }
  });
  await check('507 for another query is never applied to the current question', async () => {
    const failure = fixture({ outcome: 'persistence_error', request: { ...request, query: 'other query' } });
    globalThis.fetch = async url => url.includes('/config') ? response({ mode: 'experimental_offline_demo' }) : response(failure, 507);
    await assert.rejects(api.runExperimental(request, false, () => {}), /không khớp/);
  });
  await check('All rejection/error/offline states suppress accepted prose, even with a stray report', () => {
    for (const outcome of ['abstain', 'validation_failed', 'provider_error', 'rate_limited', 'persistence_error',
      'runtime_error', 'not_run_request_limit', 'not_run_after_stop', 'dry_run_no_generation', 'offline_source_review']) {
      const value = fixture({ outcome });
      assert(!acceptedExperimentalDraft(value));
      assert.doesNotMatch(render(value), /data-testid="accepted-answer"|\[SYNTHETIC\] Draft only/);
    }
    assert.match(experimentalStatus(fixture({ outcome: 'not_run_after_stop' })), /stopped_reason/);
  });
  await check('RAG never displays graph objects; GraphRAG drops edges whose endpoints are absent', () => {
    const context = { traversal: { nodes: [{ node_id: 'a', label: 'Synthetic node' }],
      edges: [{ edge_id: 'invalid', source_node_id: 'a', target_node_id: 'absent' }] } };
    assert.deepEqual(api.experimentalGraph(fixture({ context })), []);
    assert.equal(api.experimentalGraph(fixture({ request: { ...request, branch: 'graphrag' }, context })).length, 1);
  });
  await check('Main dashboard renders all three resizable panes without checkpoint files', () => {
    const html = renderToStaticMarkup(React.createElement(App));
    assert.equal((html.match(/role="separator"/g) || []).length, 3);
    assert.match(html, /Khôi phục bố cục/);
    assert.match(html, /Offline · 0 request LLM/);
  });
  await check('Source review allows retrieval only and hides nonexistent historical replay', () => {
    const panel = runtime_mode => renderToStaticMarkup(React.createElement(ChatPanel, {
      scenarios: [], selectedScenario: request.scenario_id, isLoading: false, theme: 'dark',
      onSelectScenario() {}, onHunt: async () => null, onModeChange() {}, mode: 'experimental',
      experimental: { query: request.query, branch: 'rag', liveEnabled: false, response: null,
        configuration: { presets: [{ ...request, case_id: 'SYNTHETIC' }], generation_disabled: true,
          runtime_mode, saved_replay_available: false, mode: 'experimental_offline_demo' } },
    }));
    const review = panel('offline_source_review');
    assert.doesNotMatch(review, /Xem bản lưu/);
    assert.doesNotMatch(review, /<select aria-label="Chế độ"/);
    assert.doesNotMatch(review.match(/<button type="submit"[^>]*>/)[0], /\sdisabled(?:=|\s|>)/);
    assert.match(panel('historical_replay_only').match(/<button type="submit"[^>]*>/)[0], /\sdisabled(?:=|\s|>)/);
  });
  console.log(JSON.stringify({ passed: true, fixture_kind: 'synthetic_transport_only', checks, llm_requests: 0,
    browser_visual_verified: false }, null, 2));
} finally {
  globalThis.fetch = originalFetch;
  await server.close();
}
