/** Real saved LLM payloads; rendering/GET-only checks, never contacts any provider. */
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import TestRenderer, { act } from 'react-test-renderer';
import { createServer } from 'vite';

const root = dirname(fileURLToPath(import.meta.url));
const required = [
  '/../outputs/demo/deepseek_live_20261112_v1/mshta_graphrag_response.json',
  '/../outputs/demo/google_free_live_20261112_v1/mshta_graphrag_response.json',
  '/public/live-results/mshta_deepseek_20261112.json',
  '/public/live-results/current.json',
];
const missing = required.filter(file => !existsSync(root + file));
if (missing.length) {
  console.log(JSON.stringify({ skipped: true, reason: 'Original saved Live payloads are absent; synthetic report/render regressions run separately.', missing }));
  process.exit(0);
}
const original = JSON.parse(await readFile(root + '/../outputs/demo/deepseek_live_20261112_v1/mshta_graphrag_response.json', 'utf8'));
const google = JSON.parse(await readFile(root + '/../outputs/demo/google_free_live_20261112_v1/mshta_graphrag_response.json', 'utf8'));
const body = await readFile(root + '/public/live-results/mshta_deepseek_20261112.json', 'utf8');
const index = JSON.parse(await readFile(root + '/public/live-results/current.json', 'utf8'));
const server = await createServer({root,configFile:false, optimizeDeps:{noDiscovery:true,include:[]},server:{middlewareMode:true,hmr:false},appType:'custom'});
const originalFetch = globalThis.fetch;
const originalDocument = globalThis.document;
const originalWindow = globalThis.window;
Object.defineProperty(globalThis, 'crypto', {configurable:true,value:webcrypto});
globalThis.document = {documentElement:{setAttribute(){}}};
Object.defineProperty(globalThis,'localStorage',{configurable:true,value:{getItem:()=>null,setItem(){}}});
const checks=[]; let tree;
try {
  const {ExperimentalResult} = await server.ssrLoadModule('/src/components/ExperimentalResult.tsx');
  const {loadSavedLiveResult} = await server.ssrLoadModule('/src/savedLiveResult.ts');
  const {App} = await server.ssrLoadModule('/src/App.tsx');
  const {selectArtifactProfile} = await server.ssrLoadModule('/src/experimentalDashboard.ts');
  const render = response => renderToStaticMarkup(React.createElement(ExperimentalResult,{response}));
  const html = render({...original,display_origin:'saved'});
  assert.match(html,/data-testid="live-direct-answer"/);
  assert.match(html,/data-testid="technical-analysis"/);
  assert.match(html,/data-testid="live-citation-card"/);
  assert.match(html,/jsonl:line:30/); assert.match(html,/jsonl:line:398/);
  assert.match(html,/data-testid="live-limitations"/);
  assert.match(html,/Kết quả LLM đã lưu/); assert.match(html,/0 API calls/);
  for (const id of ['readable-attack-chain','live-mitre','live-sigma','source-presentation','fresh-llm-evidence'])
    assert(!html.includes(`data-testid="${id}"`));
  assert(!html.includes('BM25 / JSON graph'));
  checks.push('Real DeepSeek answer, analysis, citations and limits render; empty chain/MITRE/Sigma and offline demo content stay hidden');
  const googleHtml=render({...google,display_origin:'saved'});
  for(const id of ['readable-attack-chain','live-mitre','live-sigma']) assert(googleHtml.includes(`data-testid="${id}"`));
  checks.push('Non-empty chain/MITRE/Sigma from the real earlier Google response map without fabricated data');
  const fresh=render({...original,display_origin:'fresh'});
  assert.match(fresh,/data-testid="fresh-llm-evidence"/);
  assert(!fresh.includes('Kết quả LLM đã lưu'));
  for(const outcome of ['validation_failed','provider_error','persistence_error']) {
    const rejected=render({...original,outcome,diagnostic:{status:'rejected'},display_origin:'saved'});
    assert(!rejected.includes('data-testid="accepted-answer"'));
    assert(!rejected.includes('data-testid="live-report-cards"'));
    assert.match(rejected,/không phải accepted answer/);
  }
  checks.push('Rejected outcomes never expose report cards as accepted; fresh and saved generation labels differ');
  const sparse=render({...original,report:{},display_origin:'saved'});
  for(const id of ['live-direct-answer','technical-analysis','live-limitations','live-citations','live-mitre','live-sigma'])
    assert(!sparse.includes(`data-testid="${id}"`));
  checks.push('Missing fields do not create sections, facts or statistics');
  const config={...original.configuration,current_source_profile:true,load_latest_on_open:true,
    presets:[],runtime_mode:'interactive_per_question',profile_id:'live-ui-check'};
  const calls=[];
  globalThis.fetch=async(url,init)=>{
    assert.equal(init?.method||'GET','GET','Opening saved Live results must never POST');
    calls.push(url);
    if(url.includes('/config'))return {ok:true,json:async()=>config};
    if(url.includes('/recent'))return {ok:true,json:async()=>null};
    if(url==='/live-results/current.json')return {ok:true,json:async()=>index};
    if(url===index.response_url)return {ok:true,text:async()=>body};
    assert.fail('Unexpected network request '+url);
  };
  const saved=await loadSavedLiveResult(config);
  assert.equal(saved.display_origin,'saved');
  assert.deepEqual(saved.report,original.report); assert.deepEqual(saved.validation,original.validation);
  assert.deepEqual(saved.generation_evidence,original.generation_evidence);
  assert.equal(saved.configuration.profile_id,original.configuration.profile_id);
  selectArtifactProfile('live-ui-check');
  await act(async()=>{tree=TestRenderer.create(React.createElement(App));await new Promise(r=>setTimeout(r,80));});
  assert.equal(tree.root.findAllByProps({'data-testid':'accepted-answer'}).length,1);
  assert.equal(tree.root.findAll(n=>n.props.role==='separator').length,3);
  assert.equal(tree.root.findByProps({'aria-label':'Bật Live'}).props.checked,false);
  assert.equal(tree.root.findByProps({'data-testid':'graph-pane'}).props['data-element-count'],41);
  assert.equal(tree.root.findByProps({'aria-label':'Câu hỏi'}).props.value,original.request.query);
  assert(!calls.some(url=>url.includes('/hunt')));
  checks.push('Real App loads the saved actual result via GET, restores its GraphRAG graph, preserves all three dividers and keeps Live consent off');
  globalThis.fetch=async(url)=>url==='/live-results/current.json'?{ok:true,json:async()=>index}:{ok:true,text:async()=>body+' '};
  await assert.rejects(()=>loadSavedLiveResult(config),/Hash/);
  globalThis.fetch=async(url)=>url==='/live-results/current.json'?{ok:true,json:async()=>index}:{ok:true,text:async()=>body};
  await assert.rejects(()=>loadSavedLiveResult({...config,artifacts:{}}),/không khớp/);
  checks.push('Tampered payload hash or mismatched ground-truth binding prevents saved display');
  await act(async()=>tree.unmount()); tree=null;
  globalThis.window={location:{search:'?view=saved-mshta'},history:{replaceState(){}},addEventListener(){},removeEventListener(){}};
  calls.length=0;
  globalThis.fetch=async(url,init)=>{
    assert.equal(init?.method||'GET','GET');calls.push(url);
    if(url.includes('/config'))return {ok:true,json:async()=>config};
    assert(!url.includes('/recent'),'Explicit saved view must not be replaced by the latest rejected result');
    if(url==='/live-results/current.json')return {ok:true,json:async()=>index};
    if(url===index.response_url)return {ok:true,text:async()=>body};
    assert.fail('Unexpected request '+url);
  };
  await act(async()=>{tree=TestRenderer.create(React.createElement(App));await new Promise(r=>setTimeout(r,80));});
  assert.equal(tree.root.findAllByProps({'data-testid':'accepted-answer'}).length,1);
  assert.equal(tree.root.findAllByProps({'data-testid':'live-command-line'}).length,1);
  assert.equal(tree.root.findByProps({'data-testid':'settings-fold'}).props.open,false);
  assert.equal(tree.root.findByProps({'data-testid':'chat-composer'}).props.hidden,true);
  assert(!JSON.stringify(tree.toJSON()).includes('Sinh lúc'));
  assert.equal(tree.root.findAll(n=>n.props.role==='separator').length,3);
  assert(!calls.some(url=>url.includes('/recent')||url.includes('/hunt')));
  checks.push('Explicit saved-MSHTA URL ignores recent/rejected, opens the real accepted answer/command/citations/limits with collapsed settings and hidden composer');
  console.log(JSON.stringify({passed:true,checks,llm_requests:0,fixtures:'Actual saved DeepSeek and Google MSHTA responses',browser_visual_verified:false},null,2));
} finally {
  if(tree)await act(async()=>tree.unmount());
  globalThis.fetch=originalFetch;globalThis.document=originalDocument;globalThis.window=originalWindow;await server.close();
}
