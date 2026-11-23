/** Current UI regressions. SYNTHETIC transport only; never contacts a model. */
import assert from 'node:assert/strict';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import React from 'react';
import TestRenderer, { act } from 'react-test-renderer';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

const root=dirname(fileURLToPath(import.meta.url));
const server=await createServer({root,configFile:false,optimizeDeps:{noDiscovery:true,include:[]},server:{middlewareMode:true,hmr:false},appType:'custom'});
const oldFetch=globalThis.fetch,oldDocument=globalThis.document;
globalThis.document={documentElement:{setAttribute(){}}};
Object.defineProperty(globalThis,'localStorage',{configurable:true,value:{getItem:()=>null,setItem(){}}});
const configuration={mode:'experimental_live_demo',runtime_mode:'interactive_per_question',current_source_profile:true,
  load_latest_on_open:true,generation_disabled:false,maximum_llm_requests:2,llm_http_attempts:2,
  saved_replay_available:false,legacy_available:false,profile_id:'synthetic-current',artifact_profiles:[],
  model:{model_name:'SYNTHETIC-MODEL'},presets:[{case_id:'PS-DIRECT',scenario_id:'mshta-powershell',query:'SYNTHETIC preset'}]};
const response={request:{query:'SYNTHETIC completed question',scenario_id:'mshta-powershell',branch:'rag'},
  outcome:'accepted_draft',report:{direct_answer:'SYNTHETIC answer',technical_analysis:'SYNTHETIC analysis with citation',attack_chain:[]},
  validation:{status:'passed'},result:{fallback_used:false,llm_http_attempts:1},configuration,
  provenance:{mode:'interactive_per_question',display_source:'current_session_result; read_only; zero_new_calls'},
  generation_evidence:{created_utc:'SYNTHETIC-TIME',model_output_sha256:'a'.repeat(64),new_llm_response:true,benchmark_result:false},
  context:{retrieval:{hits:[]},traversal:{}},evidence_contract:{units:[]}};
const calls=[];let tree;
try {
  const {App}=await server.ssrLoadModule('/src/App.tsx');
  const {ExperimentalResult}=await server.ssrLoadModule('/src/components/ExperimentalResult.tsx');
  const {selectArtifactProfile}=await server.ssrLoadModule('/src/experimentalDashboard.ts');
  for (const display_origin of ['fresh', 'saved', 'current_session']) {
    const sample = {...response, display_origin, report: {...response.report, attack_chain: [
      {step_number: 1, action: 'SYNTHETIC event', timestamp: 'SYNTHETIC-EVENT-TIME'}
    ]}};
    const original = JSON.stringify(sample);
    const markup = renderToStaticMarkup(React.createElement(ExperimentalResult, {response: sample}));
    assert(!markup.includes('Sinh lúc'));
    assert(!markup.includes(sample.generation_evidence.created_utc));
    assert(markup.includes('SYNTHETIC-MODEL'));
    assert(markup.includes('SYNTHETIC-EVENT-TIME'));
    assert(!/<(?:span|p)[^>]*>\s*<\/(?:span|p)>/.test(markup), 'No empty timestamp row remains');
    assert.equal(markup.includes('data-testid="fresh-llm-evidence"'), display_origin === 'fresh');
    assert(markup.includes(display_origin === 'fresh' ? 'Phản hồi LLM mới' : 'đọc lại'));
    assert.equal(JSON.stringify(sample), original, 'Rendering must preserve original metadata');
  }
  selectArtifactProfile('synthetic-current');
  globalThis.fetch=async(url,init)=>{
    calls.push({url,method:init?.method||'GET'});
    assert.equal(init?.method||'GET','GET','Opening the current UI must never generate');
    return {ok:true,json:async()=>url.includes('/config')?configuration:response};
  };
  await act(async()=>{tree=TestRenderer.create(React.createElement(App));await new Promise(resolve=>setTimeout(resolve,0));});
  assert(calls.some(c=>c.url.includes('/recent')));
  assert.equal(tree.root.findAllByProps({'data-testid':'accepted-answer'}).length,1);
  assert.equal(tree.root.findAllByProps({'data-testid':'technical-analysis'}).length,1);
  assert.equal(tree.root.findAllByProps({'data-testid':'fresh-llm-evidence'}).length,0);
  assert(JSON.stringify(tree.toJSON()).includes('Kết quả trong phiên hiện tại'));
  assert.equal(tree.root.findAllByProps({'data-testid':'source-presentation'}).length,0);
  assert.equal(tree.root.findAllByProps({'aria-label':'Chế độ'}).length,0);
  assert.equal(tree.root.findAllByProps({'aria-label':'Nhánh'}).length,1);
  assert.equal(tree.root.findByProps({'aria-label':'Bật Live'}).props.checked,false);
  assert.equal(tree.root.findAll(node=>node.props.role==='separator').length,3);
  assert.equal(tree.root.findAll(node=>node.type==='button' && String(node.props.children).includes('Saved replay')).length,0);
  assert.equal(tree.root.findByProps({'data-testid':'graph-pane'}).props['data-element-count'],0);
  assert(JSON.stringify(tree.toJSON()).includes('SYNTHETIC-MODEL'));
  assert(!JSON.stringify(tree.toJSON()).includes('Sinh lúc'));
  assert(!JSON.stringify(tree.toJSON()).includes(response.generation_evidence.created_utc));
  const before=calls.length;
  await act(async()=>tree.root.findByProps({'aria-label':'Nhánh'}).props.onChange({target:{value:'graphrag'}}));
  assert.equal(calls.length,before);
  assert.equal(tree.root.findAllByProps({'data-testid':'accepted-answer'}).length,0);
  console.log(JSON.stringify({passed:true,checks:[
    'Current session answer loads using GET only; no automatic LLM request',
    'Current UI renders the answer, analysis and model without a generation timestamp',
    'Fresh, saved and current-session fixtures retain event times, model and origin without empty timestamp rows or data edits',
    'Historical replay and unavailable legacy routes are hidden',
    'All three pane separators remain in the current live UI',
    'RAG never shows graph; branch change clears stale answer without generation',
    'Live consent remains unchecked on opening the page'
  ],fixture_kind:'SYNTHETIC transport with real React hooks',llm_requests:0,browser_visual_verified:false},null,2));
} finally {
  if(tree)await act(async()=>tree.unmount());
  globalThis.fetch=oldFetch;globalThis.document=oldDocument;await server.close();
}
