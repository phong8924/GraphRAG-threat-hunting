/** React hook/interaction regressions. SYNTHETIC transport fixtures, no browser or provider. */
import assert from 'node:assert/strict';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import React from 'react';
import TestRenderer, { act } from 'react-test-renderer';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const root = dirname(fileURLToPath(import.meta.url));
const server = await createServer({ root, configFile: false, optimizeDeps: { noDiscovery: true, include: [] }, server: { middlewareMode: true, hmr: false }, appType: 'custom' });
const originalFetch = globalThis.fetch;
const originalDocument = globalThis.document;
globalThis.document = { documentElement: { setAttribute() {} } };
Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: { getItem: () => null, setItem() {} } });
const presets = ['purplesharp-ad', 'mshta-powershell', 'regsvr32-c2'].map(scenario_id => ({ scenario_id, case_id: scenario_id, query: `[SYNTHETIC] ${scenario_id} source query` }));
const config = { mode: 'experimental_offline_demo', runtime_mode: 'offline_source_review', generation_disabled: true,
  maximum_llm_requests: 0, presets, profile_id: 'synthetic', saved_replay_available: false, artifact_profiles: [] };
const ref = { source_file: 'SYNTHETIC.jsonl', raw_record_ref: 'fixture:record:1' };
const fixture = request => ({ request, outcome: 'offline_source_review', result: { llm_http_attempts: 0, fallback_used: false },
  configuration: config, provenance: { mode: 'offline_source_review' }, report: null, validation: null,
  context: { source_ground_truth: { sha256: 'a'.repeat(64) }, retrieval: { hits: [] }, traversal: request.branch === 'graphrag' ? { nodes: [{ node_id: 'synthetic-node', label: 'SYNTHETIC', node_type: 'process', attributes: {}, source: {}, source_references: [] }], edges: [] } : {} },
  evidence_contract: { units: [] },
  presentation: { schema_version: 'source-presentation/v1', scope: 'scenario_overview', not_llm_generated: true,
    scenario_id: request.scenario_id, title: `SYNTHETIC ${request.scenario_id}`, description: 'Synthetic transport fixture only.',
    review_status: 'pending_human_review', source_ground_truth: { path: 'synthetic.json', sha256: 'a'.repeat(64) },
    metrics: [{ label: 'Nhóm bằng chứng', value: 1 }], relationships: [{ relationship_id: 'synthetic-relation', source: 'SYNTHETIC-A', target: 'SYNTHETIC-B', action: 'liên quan', status: 'inferred', source_references: [ref], json_pointer: '/relationships/0' }],
    evidence_cards: [{ evidence_id: 'synthetic-evidence', title: 'SYNTHETIC evidence', summary: 'Fixture only', observation_count: 1, event_ids: [], source_references: [ref], status: 'observed', json_pointer: '/evidence/0' }],
    techniques: [], limitations: ['Synthetic; no conclusion.'], source_limitations: [] } });
const checks = [];
let tree;
const settle = async () => { await new Promise(resolve => setTimeout(resolve, 0)); };
try {
  const { App } = await server.ssrLoadModule('/src/App.tsx');
  const { initialOfflineDemo, selectArtifactProfile } = await server.ssrLoadModule('/src/experimentalDashboard.ts');
  const { ExperimentalResult } = await server.ssrLoadModule('/src/components/ExperimentalResult.tsx');
  const { sourceMarkdown } = await server.ssrLoadModule('/src/components/SourcePresentation.tsx');
  selectArtifactProfile('synthetic');
  assert.equal(initialOfflineDemo(config).scenario_id, 'mshta-powershell');
  for (const overrides of [{ mode: 'experimental_live_demo' }, { maximum_llm_requests: 6 }, { generation_disabled: false }, { runtime_mode: 'interactive_per_question' }])
    assert.equal(initialOfflineDemo({ ...config, ...overrides }), null);
  checks.push('Bootstrap is restricted to cap0 offline source review; live/interactive profiles never auto-submit');
  const calls = [];
  globalThis.fetch = async (url, init) => {
    if (!url.startsWith('/experimental-api/')) assert.fail('Demo must not call production/LLM routes');
    if (url.includes('/config')) return { ok: true, json: async () => config };
    const request = JSON.parse(init.body); calls.push(request);
    return { ok: true, json: async () => fixture(request) };
  };
  await act(async () => { tree = TestRenderer.create(React.createElement(App)); await settle(); });
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0], { query: presets[1].query, scenario_id: 'mshta-powershell', branch: 'graphrag' });
  assert.equal(tree.root.findByProps({ 'data-testid': 'graph-pane' }).props['data-element-count'], 1);
  assert.equal(tree.root.findAllByProps({ 'data-testid': 'overview-evidence-card' }).length, 1);
  assert.equal(tree.root.findAllByProps({ 'data-testid': 'source-presentation' }).length, 1);
  checks.push('Mounting the real App automatically fills the graph, evidence and readable MSHTA presentation');
  await act(async () => { await tree.root.findByProps({ 'aria-label': 'Demo purplesharp-ad' }).props.onClick(); await settle(); });
  assert.equal(calls.at(-1).scenario_id, 'purplesharp-ad');
  assert.equal(calls.at(-1).branch, 'graphrag');
  assert.equal(tree.root.findAllByProps({ 'data-testid': 'source-presentation' }).length, 1);
  assert(JSON.stringify(tree.toJSON()).includes('SYNTHETIC purplesharp-ad'));
  checks.push('One-click demo switches scenario atomically and keeps its response despite scenario effects');
  const rag = tree.root.findAll(node => node.type === 'button' && node.props.children === 'RAG')[0];
  await act(async () => { rag.props.onClick(); await settle(); });
  assert.equal(calls.at(-1).branch, 'rag');
  assert.equal(tree.root.findByProps({ 'data-testid': 'graph-pane' }).props['data-element-count'], 0);
  assert.equal(tree.root.findAllByProps({ 'data-testid': 'source-presentation' }).length, 1);
  checks.push('RAG comparison re-queries immediately and never displays a GraphRAG graph');
  const count = calls.length;
  await act(async () => { tree.root.findByProps({ 'aria-label': 'Câu hỏi' }).props.onChange({ target: { value: 'Editing a new query' } }); });
  assert.equal(calls.length, count);
  assert.equal(tree.root.findAllByProps({ 'data-testid': 'source-presentation' }).length, 1);
  checks.push('Typing does not blank the existing explicitly labelled scenario overview or submit a request');
  const response = fixture(calls[0]);
  const html = renderToStaticMarkup(React.createElement(ExperimentalResult, { response }));
  assert.match(html, /chưa gọi LLM/);
  assert.doesNotMatch(html, /data-testid="accepted-answer"/);
  assert.doesNotMatch(html, /<details[^>]*\bopen/);
  assert.match(sourceMarkdown(response.presentation), /không phải câu trả lời LLM/);
  assert.match(sourceMarkdown(response.presentation), /fixture:record:1/);
  assert.match(sourceMarkdown(response.presentation), /SHA-256/);
  checks.push('Presentation and Markdown export preserve source references and never claim an accepted LLM answer');
  for (const overrides of [{ scenario_id: 'another-scenario' }, { source_ground_truth: { path: 'other.json', sha256: 'b'.repeat(64) } }, { not_llm_generated: false }]) {
    const mismatch = { ...response, presentation: { ...response.presentation, ...overrides } };
    assert.doesNotMatch(renderToStaticMarkup(React.createElement(ExperimentalResult, { response: mismatch })), /data-testid="source-presentation"/);
  }
  checks.push('A presentation from another scenario/source hash or with an LLM label cannot be shown as source review');
  await act(async () => tree.unmount()); tree = null;
  calls.length = 0;
  globalThis.fetch = async url => { assert(url.includes('/config')); return { ok: true, json: async () => ({ ...config, mode: 'experimental_live_demo', maximum_llm_requests: 6 }) }; };
  await act(async () => { tree = TestRenderer.create(React.createElement(App)); await settle(); });
  assert.equal(tree.root.findAllByProps({ 'data-testid': 'source-presentation' }).length, 0);
  checks.push('A live configuration does not bootstrap a demo or trigger generation');
  console.log(JSON.stringify({ passed: true, checks, fixture_kind: 'SYNTHETIC transport + real React hooks', llm_requests: 0, browser_visual_verified: false }, null, 2));
} finally {
  if (tree) await act(async () => tree.unmount());
  globalThis.fetch = originalFetch;
  globalThis.document = originalDocument;
  await server.close();
}
