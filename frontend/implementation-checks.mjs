/** Self-contained implementation-plan regressions: synthetic transport, no provider or model. */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, webcrypto } from 'node:crypto';
import React from 'react';
import TestRenderer, { act } from 'react-test-renderer';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const root = dirname(fileURLToPath(import.meta.url));
const server = await createServer({ root, configFile: false, optimizeDeps: { noDiscovery: true, include: [] },
  server: { middlewareMode: true, hmr: false }, appType: 'custom' });
const previous = { fetch: globalThis.fetch, document: globalThis.document, window: globalThis.window,
  crypto: Object.getOwnPropertyDescriptor(globalThis, 'crypto'), storage: Object.getOwnPropertyDescriptor(globalThis, 'localStorage') };
const attributes = {}, classes = new Set(), storage = new Map([['soc_theme', 'light']]);
globalThis.document = { documentElement: { setAttribute: (key, value) => { attributes[key] = value; },
  classList: { toggle: (key, on) => on ? classes.add(key) : classes.delete(key) } } };
Object.defineProperty(globalThis, 'crypto', { configurable: true, value: webcrypto });
Object.defineProperty(globalThis, 'localStorage', { configurable: true,
  value: { getItem: key => storage.get(key), setItem: (key, value) => storage.set(key, value) } });
const checks = [];
let tree;
const flush = async () => { await new Promise(resolve => setTimeout(resolve, 0)); };
const unmount = async () => { if (tree) await act(async () => tree.unmount()); tree = null; };
const json = (payload, status = 200) => ({ ok: status >= 200 && status < 300, status, json: async () => payload });
const preset = { case_id: 'PS-DIRECT', query: '[SYNTHETIC] investigated query', scenario_id: 'mshta-powershell' };
const baseConfig = { mode: 'experimental_offline_demo', presets: [preset], llm_http_attempts: 0, maximum_llm_requests: 0,
  stopped_reason: null, profile_id: 'current', legacy_available: false,
  artifact_profiles: [{ id: 'current', label: 'Current' }, { id: 'missing', label: 'Missing historical profile' }] };
const fixture = { request: { query: preset.query, scenario_id: preset.scenario_id, branch: 'graphrag' },
  outcome: 'accepted_draft', result: { fallback_used: false, llm_http_attempts: 1 }, validation: { status: 'passed' },
  report: { verdict: 'SUSPICIOUS', direct_answer: '[SYNTHETIC] Draft', executive_summary: 'Synthetic executive summary',
    technical_analysis: 'Synthetic analysis', containment_recommendations: ['Synthetic follow-up'],
    attack_chain: [{ step_number: 1, source_entity: 'source|table', action: 'created\nprocess', target_entity: 'target', evidence_ref: 'jsonl:line:1' }],
    evidence_refs: ['jsonl:line:1'], mitre_mappings: [{ technique_id: 'T1218.005', technique_name: 'Synthetic', confidence: 'candidate' }] },
  configuration: baseConfig, provenance: { mode: 'synthetic_fixture' },
  context: { source_ground_truth: { sha256: 'a'.repeat(64) }, traversal: { nodes: [], edges: [] } },
  evidence_contract: { units: [{ origin: { kind: 'chunk', item_id: 'synthetic-evidence' }, status: 'candidate',
    source: { object_id: 'jsonl:line:1', json_pointer: '/synthetic' }, source_references: [{ raw_record_ref: 'jsonl:line:1' }],
    properties: { source_observations: ['mshta.exe', 'regsvr32.exe', 'cmd.exe', 'PurpleSharp.exe'].map(process_name =>
      ({ canonical_fields: { process_name, command_line: `${process_name} [SYNTHETIC]` }, raw_record_ref: 'jsonl:line:1' })) } }] } };
try {
  const { App } = await server.ssrLoadModule('/src/App.tsx');
  const api = await server.ssrLoadModule('/src/experimentalDashboard.ts');
  const { loadSavedLiveResult } = await server.ssrLoadModule('/src/savedLiveResult.ts');
  const { LiveReport } = await server.ssrLoadModule('/src/components/LiveReport.tsx');
  const { sourceStatus } = await server.ssrLoadModule('/src/components/SourcePresentation.tsx');
  const { experimentalDraftMarkdown } = await server.ssrLoadModule('/src/components/ExperimentalResult.tsx');
  assert.match(api.formatFailureDetail({ detail: [{ loc: ['body', 'branch'], msg: 'Required' }] }), /branch: Required/);
  assert.match(api.formatFailureDetail({ detail: { reason: 'unavailable', retry_after_seconds: 120 } }), /unavailable/);
  checks.push('FastAPI array and object failures preserve actionable details');

  const css = readFileSync(root + '/src/index.css', 'utf8');
  const luminance = hex => {
    const rgb = hex.match(/[a-f\d]{2}/gi).map(v => parseInt(v, 16) / 255).map(v => v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4);
    return rgb[0] * .2126 + rgb[1] * .7152 + rgb[2] * .0722;
  };
  for (const block of [css.match(/:root\s*\{([^}]+)/)[1], css.match(/\[data-theme="light"\]\s*\{([^}]+)/)[1]]) {
    const values = Object.fromEntries([...block.matchAll(/(--[\w-]+):\s*(#[a-f\d]{6})/gi)].map(m => [m[1], m[2]]));
    for (const key of ['--text-main', '--text-muted', '--accent-cyan', '--status-amber', '--status-emerald', '--status-rose']) {
      const pair = [luminance(values['--bg-app']), luminance(values[key])].sort((a,b) => a-b);
      assert((pair[1] + .05) / (pair[0] + .05) >= 4.5, `${key} contrast must meet AA`);
    }
  }
  for (const page of ['index', 'experimental', 'qa']) assert.doesNotMatch(readFileSync(`${root}/${page}.html`, 'utf8'), /fonts\.googleapis/);
  checks.push('Light and dark semantic text colors meet AA on app backgrounds; HTML fonts stay offline');

  const compact = renderToStaticMarkup(React.createElement(LiveReport, { response: { ...fixture, display_compact: true } }));
  for (const content of ['mshta.exe', 'regsvr32.exe', 'cmd.exe', 'PurpleSharp.exe', 'Synthetic executive summary', 'candidate', 'Synthetic follow-up']) assert(compact.includes(content));
  assert.match(compact, /<details/);
  const md = experimentalDraftMarkdown(fixture);
  assert.match(md, /source\\\|table/); assert.match(md, /created process/); assert.match(md, /Khuyến nghị/); assert.match(md, /Citations/);
  assert.equal(sourceStatus('not_supported_by_observed_command'), 'Không được lệnh quan sát hỗ trợ');
  assert.equal(sourceStatus('not_assessed'), 'Chưa đánh giá');
  checks.push('Compact reports retain process commands, verdict, summary, confidence, follow-up and escaped draft Markdown');

  api.selectArtifactProfile(undefined);
  const urls = [];
  globalThis.window = { location: { search: '?saved=PS-DIRECT&branch=graphrag', pathname: '/' },
    history: { replaceState: (...args) => urls.push(args[2]) }, addEventListener() {}, removeEventListener() {} };
  const study = { ...baseConfig, saved_study_viewer: true, saved_replay_available: true };
  const calls = [];
  globalThis.fetch = async (url, init) => {
    assert.equal(init?.method || 'GET', 'GET'); calls.push(url);
    return json(url.includes('/config') ? study : { ...fixture, outcome: 'validation_failed', report: null,
      diagnostic: { reason: 'Synthetic rejected response' }, configuration: study,
      graph_availability: { status: 'unavailable', message: 'Synthetic missing local graph; saved answer retained' } });
  };
  await act(async () => { tree = TestRenderer.create(React.createElement(App)); await flush(); });
  assert(calls.some(url => url.includes('/saved?case_id=PS-DIRECT&branch=graphrag')));
  assert.equal(tree.root.findAllByProps({ 'data-testid': 'accepted-answer' }).length, 0);
  assert(JSON.stringify(tree.toJSON()).includes('Synthetic missing local graph'));
  assert.equal(tree.root.findAllByProps({ 'aria-label': 'Xem bản MSHTA accepted đã lưu' }).length, 0);
  assert(tree.root.findAll(node => node.type === 'a' && node.props.href === '/results').length > 0);
  assert.equal(attributes['data-theme'], 'light'); assert(!classes.has('dark'));
  await unmount();
  checks.push('Saved study URL selects exact case/branch, shows rejection and graph warning, links catalog and applies stored light theme');

  globalThis.window.location.search = '';
  api.selectArtifactProfile('current');
  globalThis.fetch = async url => url.includes('profile=missing') ? json({ detail: 'Missing historical profile' }, 409) : json(baseConfig);
  await act(async () => { tree = TestRenderer.create(React.createElement(App)); await flush(); });
  await act(async () => tree.root.findByProps({ 'aria-label': 'Cấu hình artifacts' }).props.onChange({ target: { value: 'missing' } }));
  assert.equal(tree.root.findByProps({ 'aria-label': 'Cấu hình artifacts' }).props.value, 'current');
  assert.equal(api.getArtifactProfile(), 'current');
  assert.equal(tree.root.findByProps({ 'aria-label': 'Cấu hình artifacts' }).props.disabled, false);
  await unmount();
  checks.push('HTTP409 restores the prior configuration/profile and unlocks the dropdown');

  const liveConfig = { ...baseConfig, current_source_profile: true, runtime_mode: 'interactive_per_question',
    model: { model_name: 'SYNTHETIC', base_url: 'https://invalid.example' },
    artifacts: { [preset.scenario_id]: { gt_path: { sha256: 'a'.repeat(64) } } } };
  const saved = { ...fixture, configuration: liveConfig, provenance: { mode: 'interactive_per_question' },
    generation_evidence: { new_llm_response: true, benchmark_result: false } };
  const body = JSON.stringify(saved);
  const index = { schema_version: 'saved-live-result/v1', response_url: '/live-results/synthetic.json',
    response_sha256: createHash('sha256').update(body).digest('hex') };
  globalThis.fetch = async url => url.includes('/config') ? json(liveConfig) : url === '/live-results/current.json' ? json(index) : { ok: true, text: async () => body };
  globalThis.window.location.search = '?view=saved-mshta';
  await act(async () => { tree = TestRenderer.create(React.createElement(App)); await flush(); await flush(); });
  assert.equal(tree.root.findByProps({ 'data-testid': 'chat-composer' }).props.hidden, true);
  await act(async () => tree.root.findByProps({ 'aria-label': 'Xem bản MSHTA accepted đã lưu' }).props.onClick());
  assert.notEqual(tree.root.findByProps({ 'data-testid': 'chat-composer' }).props.hidden, true);
  assert.equal(urls.at(-1), '/');
  await unmount();
  Object.defineProperty(globalThis, 'crypto', { configurable: true, value: {} });
  await assert.rejects(loadSavedLiveResult(liveConfig), /WebCrypto/);
  checks.push('Saved-MSHTA view exits back to composer/root URL; unavailable WebCrypto fails clearly');
  console.log(JSON.stringify({ passed: true, checks, fixture_kind: 'synthetic_transport', llm_requests: 0, browser_visual_verified: false }, null, 2));
} finally {
  await unmount();
  globalThis.fetch = previous.fetch; globalThis.document = previous.document; globalThis.window = previous.window;
  if (previous.crypto) Object.defineProperty(globalThis, 'crypto', previous.crypto); else delete globalThis.crypto;
  if (previous.storage) Object.defineProperty(globalThis, 'localStorage', previous.storage); else delete globalThis.localStorage;
  await server.close();
}
