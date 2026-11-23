import React, { useEffect, useRef, useState } from 'react';
import ReactDOM from 'react-dom/client';
import { acceptedExperimentalDraft, ExperimentalResponse, experimentalStatus } from './experimentalState';
import { formatFailureDetail, initialExperimentalPreset } from './experimentalDashboard';
import { triggerBlobDownload } from './components/SourcePresentation';
import './index.css';

type Preset = { case_id: string; query: string; scenario_id: string };
type Configuration = Record<string, any> & { presets: Preset[]; fixture_ids: string[] };
const json = (value: unknown) => JSON.stringify(value, null, 2);

class PageErrorBoundary extends React.Component<{ children: React.ReactNode }, { error: Error | null }> {
  state: { error: Error | null } = { error: null };
  static getDerivedStateFromError(error: Error) { return { error }; }
  render() {
    if (this.state.error) {
      return <main className="max-w-3xl mx-auto p-6 text-soc-danger border border-rose-500/40 rounded-xl m-6">
        <h1 className="font-bold text-base">Lỗi hiển thị trang Experimental</h1>
        <p className="text-xs mt-2 font-mono break-all">{this.state.error.message}</p>
      </main>;
    }
    return this.props.children;
  }
}

async function api(url: string, init?: RequestInit) {
  const response = await fetch(url, init);
  if (!response.ok) {
    const failure = await response.json().catch(() => null);
    if (response.status === 507 && failure && failure.outcome === 'persistence_error' && failure.request && failure.result) {
      return { ...failure, report: null };
    }
    const detail = formatFailureDetail(failure);
    throw new Error(`Backend HTTP ${response.status};${detail || ' không có accepted answer.'}`);
  }
  return response.json();
}

function JsonDetails({ title, value }: { title: string; value: unknown }) {
  return <details className="border rounded-lg p-3 min-w-0 glass-card" style={{ borderColor: 'var(--border-glass)' }}>
    <summary className="cursor-pointer text-soc-accent font-medium">{title}</summary>
    <pre className="whitespace-pre-wrap break-all text-xs mt-3 select-text text-soc-muted">{json(value)}</pre>
  </details>;
}

function ExperimentalApp() {
  const [configuration, setConfiguration] = useState<Configuration | null>(null);
  const [caseId, setCaseId] = useState('');
  const [branch, setBranch] = useState('rag');
  const [scenario, setScenario] = useState('purplesharp-ad');
  const [query, setQuery] = useState('');
  const [response, setResponse] = useState<ExperimentalResponse | null>(null);
  const [fixture, setFixture] = useState('validation_failed');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const inFlight = useRef(false);
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', 'dark');
    document.documentElement.classList?.add('dark');
    api('/experimental-api/config').then(data => {
      setConfiguration(data);
      const preset = initialExperimentalPreset(data.presets);
      setCaseId(preset?.case_id || ''); setQuery(preset?.query || '');
      if (preset) setScenario(preset.scenario_id);
    }).catch(err => setError(err instanceof Error ? err.message : String(err)));
  }, []);

  function selectCase(id: string) {
    setCaseId(id);
    const preset = configuration?.presets?.find(p => p.case_id === id);
    if (preset) { setQuery(preset.query); setScenario(preset.scenario_id); }
    setResponse(null); setError('');
  }
  async function run(kind: 'hunt' | 'saved' | 'fixture') {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true); setResponse(null); setError('');
    try {
      const url = kind === 'hunt' ? '/experimental-api/hunt' : kind === 'saved' ?
        `/experimental-api/saved?case_id=${encodeURIComponent(caseId)}&branch=${branch}` :
        `/experimental-api/fixture?outcome=${encodeURIComponent(fixture)}`;
      const data = await api(url, kind === 'hunt' ? { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: json({ query, scenario_id: scenario, branch }) } : undefined);
      setResponse(data);
      setConfiguration(previous => previous ? { ...previous, ...data.configuration } : previous);
    } catch (err) { setError(err instanceof Error ? err.message : String(err)); }
    finally { inFlight.current = false; setBusy(false); }
  }
  function download() {
    if (!response) return;
    triggerBlobDownload(
      new Blob([json(response)], { type: 'application/json;charset=utf-8' }),
      `experimental-${response.provenance.mode}-${response.request.branch}-${response.outcome}.json`,
    );
  }
  const active = response?.configuration || configuration;
  const eligible = response?.eligibility?.decision || response?.gate?.decision || response?.scope?.decision;
  const reasons = response?.result?.abstention_stage === 'context_budget' ? ['context_budget_exceeded'] :
    response?.gate?.reason_codes || response?.scope?.reason_codes || [];
  const presetUnchanged = configuration?.presets?.some(p => p.case_id === caseId && p.query === query && p.scenario_id === scenario);
  return <main className="max-w-7xl mx-auto p-4 md:p-8 space-y-5 select-text text-soc-text">
    <header className="border border-amber-500/40 bg-amber-500/10 rounded-xl p-5 space-y-2">
      <h1 className="text-xl font-bold text-soc-warning">EXPERIMENTAL · RAG / GraphRAG evidence-contract demo</h1>
      <p className="text-sm text-soc-text">Draft cần review. Demo tách khỏi benchmark 15×2 đã chốt.</p>
      <p className="font-mono text-sm break-all text-soc-accent" data-testid="configuration">
        {active?.mode || 'Đang nạp cấu hình…'}
        {active?.gate_contract ? ` · ${active.gate_contract}` : ''}
        {active?.model ? ` · ${active.model.provider || 'provider'} / ${active.model.model_name || 'model'}` : ' · BM25 / no LLM'}
      </p>
      {active?.model && <p className="text-sm text-soc-muted">temperature {active?.model?.temperature ?? '—'} · max_tokens {active?.model?.max_tokens ?? '—'} · timeout {active?.model?.timeout_seconds ?? '—'}s · requests session {active?.llm_http_attempts ?? 0}/{active?.maximum_llm_requests ?? 0} · retry/fallback: tắt</p>}
      {active?.config?.retrieval && <p className="text-sm text-soc-muted">top_k {active?.config?.retrieval?.top_k} / candidate_k {active?.config?.retrieval?.candidate_k} · GraphRAG depth {active?.config?.graph_expansion?.max_depth ?? '—'} · budgets context/messages {active?.config?.maximum_context_utf8_bytes ?? '—'}/{active?.config?.maximum_messages_utf8_bytes ?? '—'} UTF-8 bytes · prompt/schema/strict validator đã pin</p>}
      {active?.release_limitation && <p role="status" className="text-sm text-soc-muted">{active.release_limitation}</p>}
    </header>
    <section className="grid md:grid-cols-3 gap-4">
      <div className="md:col-span-2 space-y-3 border rounded-xl p-4 glass-card" style={{ borderColor: 'var(--border-glass)' }}>
        <div className="flex gap-4 flex-wrap">
          <label className="text-sm">Case đã khóa <select aria-label="Case đã khóa" className="ml-2 soc-field border p-2 rounded" value={caseId} onChange={e => selectCase(e.target.value)} disabled={busy}>
            {(configuration?.presets || []).map(p => <option key={p.case_id} value={p.case_id}>{p.case_id}</option>)}
          </select></label>
          <label className="text-sm">Nhánh <select aria-label="Nhánh" className="ml-2 soc-field border p-2 rounded" value={branch} onChange={e => { setBranch(e.target.value); setResponse(null); }} disabled={busy}>
            <option value="rag">RAG</option><option value="graphrag">GraphRAG</option>
          </select></label>
        </div>
        <p className="text-sm text-soc-muted">Scenario: {scenario} · {presetUnchanged ? 'Query nguyên văn từ cases đã khóa' : 'Query tùy nhập, ngoài preset demo'}</p>
        {configuration && !(configuration.presets || []).length && <p className="text-sm text-soc-muted">Không có preset trong cấu hình; có thể nhập câu hỏi để kiểm offline.</p>}
        <textarea aria-label="Câu hỏi" className="w-full min-h-28 p-3 soc-field rounded border" value={query} onChange={e => { setQuery(e.target.value); setResponse(null); }} disabled={busy} />
        <div className="flex gap-3 flex-wrap">
          <button type="button" className="bg-cyan-500/15 border border-cyan-500/40 text-soc-accent rounded px-4 py-2 disabled:opacity-40 font-medium" disabled={!configuration || (configuration.generation_disabled && configuration.runtime_mode !== 'offline_source_review') || busy || !query.trim()} onClick={() => run('hunt')}>
            {busy ? 'Đang xử lý…' : configuration?.mode === 'experimental_live_demo' ? 'Chạy live · tối đa 1 request nếu proceed' : 'Chạy offline · 0 request LLM'}
          </button>
          {configuration?.saved_replay_available !== false && <button type="button" className="border border-amber-500/50 text-soc-warning rounded px-4 py-2 disabled:opacity-40" disabled={!configuration || busy || !presetUnchanged} onClick={() => run('saved')}>Saved experimental replay · 0 request</button>}
        </div>
      </div>
      {configuration?.stopped_reason && <p role="alert" className="text-soc-warning">Session live đã dừng: {configuration.stopped_reason}. Vẫn có thể kiểm tra gate; không gọi LLM thêm.</p>}
      {(configuration?.fixture_ids?.length ?? 0) > 0 && <aside className="border rounded-xl p-4 space-y-3 glass-card" style={{ borderColor: 'var(--border-glass)' }}>
        <h2 className="font-bold">Kiểm tra UI bằng fixtures</h2>
        <p className="text-sm text-soc-muted">Synthetic, không phải kết quả benchmark hoặc lỗi provider đã đo.</p>
        <select aria-label="Synthetic fixture" value={fixture} className="w-full soc-field border p-2 rounded" onChange={e => setFixture(e.target.value)} disabled={busy}>
          {(configuration?.fixture_ids || []).map(id => <option key={id} value={id}>{id}</option>)}
        </select>
        <button type="button" className="border rounded px-4 py-2 disabled:opacity-40 text-soc-accent border-cyan-500/40" onClick={() => run('fixture')} disabled={!configuration || busy}>Xem fixture · 0 request</button>
      </aside>}
    </section>
    {busy && <p role="status" className="text-soc-accent p-4 border rounded glass-card">Đang retrieval / gate / generation / validation theo chế độ server. Không tự retry.</p>}
    {error && <p role="alert" className="text-soc-danger border border-rose-500/40 rounded p-4 bg-rose-500/10">{error}</p>}
    {response && <section className="space-y-4" data-testid="result">
      <div className={`border rounded-xl p-5 space-y-2 glass-card ${acceptedExperimentalDraft(response) ? 'border-emerald-500/40' : 'border-amber-500/40'}`}>
        <p className="font-bold text-soc-warning break-all">Nguồn: {response.provenance.mode} · nhánh {response.request.branch.toUpperCase()} · scenario {response.request.scenario_id}</p>
        <h2 className="text-lg font-bold" data-testid="outcome">{experimentalStatus(response)}</h2>
        {response.provenance.source_generation_profile && <p className="text-sm text-soc-muted">Kết quả lịch sử: {response.provenance.source_generation_profile} · validator lúc sinh: {response.provenance.historical_validator_policy?.policy_id}. Giữ nguyên validation lúc sinh.</p>}
        <p className="whitespace-pre-wrap">Câu hỏi của response: {response.request.query}</p>
        <p>Final eligibility: <strong>{eligible || 'not_assessed'}</strong> · Policy gate: {response.gate?.decision || 'not_run'} · stage: {response.result.abstention_stage || '—'}</p>
        <p className="break-all text-soc-muted">Lý do: {reasons.length ? reasons.join(', ') : 'Không có reason code từ chối.'}</p>
        <p className="text-soc-muted">{response.provenance.mode === 'saved_experimental_replay' ? `Replay dùng 0 request; lượt lịch sử: ${response.provenance.historical_llm_http_attempts} attempt.` : `LLM HTTP attempts lượt này: ${response.result.llm_http_attempts}.`} Human review required.</p>
        <button type="button" className="underline text-soc-accent" onClick={download}>Tải response + provenance JSON ({response.outcome})</button>
      </div>
      {acceptedExperimentalDraft(response) && <article className="border border-emerald-500/40 rounded-xl p-5 space-y-4 glass-card" data-testid="accepted-answer">
        <h2 className="font-bold text-soc-success">Accepted draft · structured validation passed · chưa human-approved</h2>
        <p className="whitespace-pre-wrap">{response.report?.direct_answer}</p>
        <p className="whitespace-pre-wrap">{response.report?.executive_summary}</p>
        <p className="whitespace-pre-wrap">{response.report?.technical_analysis}</p>
        {!!response.report?.unverified_claims?.length && <div className="text-soc-warning"><p>Giới hạn / claims chưa xác minh trong draft:</p><ul className="list-disc pl-5">{response.report.unverified_claims.map((claim: string, i: number) => <li key={i}>{claim}</li>)}</ul></div>}
        <JsonDetails title="Toàn bộ draft và evidence_refs" value={response.report} />
      </article>}
      {response.diagnostic && <JsonDetails title="Rejected diagnostic — không phải accepted answer" value={response.diagnostic} />}
      {response.result.provider_error && <JsonDetails title="Provider error / rate limit — không fallback" value={response.result.provider_error} />}
      <section className="grid md:grid-cols-2 gap-3">
        <JsonDetails title="Scope, gate và final eligibility" value={{ scope: response.scope, gate: response.gate, eligibility: response.eligibility }} />
        <JsonDetails title="Configuration + artifact hashes + provenance" value={{ configuration: response.configuration, provenance: response.provenance }} />
      </section>
      <h2 className="font-bold">Evidence và citations từ supplied context</h2>
      <p className="text-sm text-soc-muted">Raw references được giữ cùng source file, JSON pointer và provenance SHA. ID tồn tại chưa chứng minh semantic support; nguồn pending giữ nguyên.</p>
      <div className="space-y-2">{(response.evidence_contract?.units || []).map((unit: any, i: number) => <JsonDetails key={i}
        title={`${unit.origin.kind}: ${unit.origin.item_id} · ${unit.status} · ${unit.source.json_pointer || 'no pointer'}`}
        value={{ ...unit, source_ground_truth: response.evidence_contract?.source_ground_truth }} />)}</div>
      {!response.context && <p className="text-soc-muted">Không retrieval context trong response này (ví dụ scope abstain hoặc synthetic fixture).</p>}
      <JsonDetails title="Supplied context (đúng context của generator/validator)" value={response.context} />
      <JsonDetails title="Messages từ prompt builder đã đánh giá" value={response.messages} />
      <JsonDetails title="Validation + result diagnostic" value={{ validation: response.validation, result: response.result }} />
      {response.revalidation && <JsonDetails title={`Revalidation offline riêng · ${response.revalidation.validator_policy_id} · ${response.revalidation.status} · không generation mới`} value={response.revalidation} />}
    </section>}
  </main>;
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <PageErrorBoundary>
    <ExperimentalApp />
  </PageErrorBoundary>,
);
