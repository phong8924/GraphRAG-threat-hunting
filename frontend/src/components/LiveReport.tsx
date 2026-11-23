import React from 'react';
import { ExperimentalResponse } from '../experimentalState';
import { EvidenceSourceCard, PresentationCard } from './SourcePresentation';

const text = (value: unknown): string | undefined => typeof value === 'string' && value.trim() ? value : undefined;
const objects = (value: unknown): Record<string, any>[] => Array.isArray(value)
  ? value.filter(v => v && typeof v === 'object' && !Array.isArray(v)) : [];
const strings = (value: unknown): string[] => Array.isArray(value) ? value.filter(v => text(v)) : [];

/** Resolve only citations actually returned by the report against its supplied units. */
export function liveCitations(response: ExperimentalResponse) {
  const units = objects(response.evidence_contract?.units);
  return [...new Set(strings(response.report?.evidence_refs))].map(reference => {
    const unit = units.find(u => u.source?.object_id === reference) ||
      units.find(u => u.object_type === 'evidence' && objects(u.source_references).some(r => r.raw_record_ref === reference)) ||
      units.find(u => objects(u.source_references).some(r => r.raw_record_ref === reference));
    return { reference, unit, summary: text(unit?.properties?.source_object?.summary) || text(unit?.properties?.summary) || text(unit?.text),
      references: objects(unit?.source_references), pointer: text(unit?.source?.json_pointer) };
  });
}

function processBasename(raw: unknown): string | undefined {
  const val = text(raw);
  if (!val) return undefined;
  return val.replace(/\\/g, '/').split('/').pop();
}

export function LiveReport({ response }: { response: ExperimentalResponse }) {
  const report = response.report!;
  const compact = response.display_compact === true;
  const verdict = text(report.verdict);
  const chain = objects(report.attack_chain).filter(s => text(s.source_entity) || text(s.target_entity) || text(s.action));
  const techniques = objects(report.mitre_mappings).filter(t => text(t.technique_id) || text(t.technique_name));
  const sigma = strings(report.sigma_matches);
  const containment = strings(report.containment_recommendations);
  const limits = strings(report.unverified_claims);
  const citations = liveCitations(response);
  const commands = new Map<string, { processName?: string; refs: { source_file?: string; raw_record_ref?: string }[] }>();
  for (const citation of citations) for (const observation of objects(citation.unit?.properties?.source_observations)) {
    const fields = observation.canonical_fields || {};
    const orig = observation.original_fields || {};
    const cmd = text(fields.command_line) || text(orig.CommandLine);
    const proc = processBasename(fields.process_name ?? orig.Image ?? orig.NewProcessName);
    if (!cmd || !proc) continue;
    const existing = commands.get(cmd) || { processName: proc, refs: [] };
    if (!existing.refs.some(ref => ref.raw_record_ref === observation.raw_record_ref && ref.source_file === observation.source_file)) {
      existing.refs.push({ source_file: observation.source_file, raw_record_ref: observation.raw_record_ref });
    }
    commands.set(cmd, existing);
  }
  const verdictStyle = verdict === 'MALICIOUS'
    ? 'border-rose-500/40 bg-rose-500/10 text-soc-danger'
    : verdict === 'SUSPICIOUS'
    ? 'border-amber-500/40 bg-amber-500/10 text-soc-warning'
    : verdict === 'BENIGN'
    ? 'border-emerald-500/40 bg-emerald-500/10 text-soc-success'
    : 'soc-subtle text-soc-muted';

  return <div className="space-y-4 text-soc-text" data-testid="live-report-cards">
    {verdict && <div className="flex items-center justify-between gap-2">
      <span className="text-[10px] text-soc-muted font-mono uppercase">Đánh giá dự thảo (cần duyệt):</span>
      <span className={`px-2 py-0.5 rounded-full border text-[10px] font-mono font-semibold uppercase ${verdictStyle}`} data-testid="live-verdict">{verdict}</span>
    </div>}
    {text(report.direct_answer) && <PresentationCard title="Câu trả lời từ LLM" highlighted testId="live-direct-answer">
      <p className={`${compact ? 'text-xs' : 'text-sm'} font-medium leading-relaxed whitespace-pre-wrap text-soc-text`}>{report.direct_answer}</p>
    </PresentationCard>}
    {!!commands.size && <PresentationCard title="Command line · bản ghi tạo tiến trình" testId="live-command-line">
      <div className="space-y-3">
        {[...commands].map(([command, info]) => <div key={command} className="space-y-1.5">
          {info.processName && <span className="inline-block text-[10px] font-mono font-semibold text-soc-accent">{info.processName}</span>}
          <code className="block whitespace-pre-wrap break-words text-[11px] text-soc-accent soc-subtle border rounded-lg p-2">{command}</code>
          {info.refs.map((ref, index) => <p key={index} className="text-[10px] font-mono text-soc-muted break-all">{ref.source_file} · {ref.raw_record_ref}</p>)}
        </div>)}
      </div>
    </PresentationCard>}
    {!compact && text(report.executive_summary) && <PresentationCard title="Tóm tắt">
      <p className="text-xs leading-relaxed whitespace-pre-wrap text-soc-text">{report.executive_summary}</p>
    </PresentationCard>}
    {!compact && text(report.technical_analysis) && <PresentationCard title="Phân tích" testId="technical-analysis">
      <p className="text-xs leading-relaxed whitespace-pre-wrap text-soc-text">{report.technical_analysis}</p>
    </PresentationCard>}
    {!!chain.length && <PresentationCard title="Các bước quan hệ" testId="readable-attack-chain">
      <ol className="space-y-3">{chain.map((step, index) => <li key={index} className="flex gap-3">
        {typeof step.step_number === 'number' && <span className="shrink-0 rounded-full bg-cyan-500/15 text-soc-accent w-6 h-6 flex items-center justify-center text-[10px] font-semibold">{step.step_number}</span>}
        <div className="min-w-0 space-y-1"><p className="text-xs text-soc-text">{[text(step.source_entity), text(step.action), text(step.target_entity)].filter(Boolean).join(' → ')}</p>
          {text(step.evidence_ref) && <p className="text-[10px] text-soc-accent break-all font-mono">{step.evidence_ref}</p>}
          {text(step.timestamp) && <p className="text-[10px] text-soc-muted font-mono">{step.timestamp}</p>}</div>
      </li>)}</ol>
    </PresentationCard>}
    {!!citations.length && <section className="space-y-2" data-testid="live-citations">
      <h3 className="text-xs font-semibold text-soc-text">Bằng chứng được trích dẫn</h3>
      {compact ? <details className="glass-card rounded-xl border p-3 text-[11px]">
        <summary className="cursor-pointer flex flex-wrap items-center gap-2">
          {citations.map(citation => <span key={citation.reference} className="text-[10px] text-soc-accent font-mono break-all">{citation.reference}</span>)}
          <span className="text-[10px] text-soc-muted ml-auto">(Mở chi tiết nguồn)</span>
        </summary>
        <div className="mt-3 space-y-2">
          {citations.map(citation => <EvidenceSourceCard key={citation.reference} title={citation.reference}
            summary={citation.summary} status={text(citation.unit?.status)} references={citation.references}
            sourcePath={citation.unit ? text(response.evidence_contract?.source_ground_truth?.path) : undefined}
            pointer={citation.pointer} testId="live-citation-card" />)}
        </div>
      </details> : citations.map(citation => <EvidenceSourceCard key={citation.reference} title={citation.reference}
        summary={citation.summary} status={text(citation.unit?.status)} references={citation.references}
        sourcePath={citation.unit ? text(response.evidence_contract?.source_ground_truth?.path) : undefined}
        pointer={citation.pointer} testId="live-citation-card">
        {citation.unit && <pre className="whitespace-pre-wrap break-all mt-2 text-soc-muted">{JSON.stringify(citation.unit, null, 2)}</pre>}
      </EvidenceSourceCard>)}
    </section>}
    {!!techniques.length && <PresentationCard title="MITRE ATT&CK" testId="live-mitre">
      <div className="space-y-2">
        {techniques.map((mapping, index) => <div key={index} className="space-y-1 border-l-2 border-amber-500/40 pl-3">
          <p className="text-xs text-soc-warning font-semibold">{[text(mapping.technique_id), text(mapping.technique_name)].filter(Boolean).join(' · ')}</p>
          {text(mapping.rationale) && <p className="text-[11px] leading-relaxed text-soc-text">{mapping.rationale}</p>}
          <p className="text-[10px] text-soc-muted">{[text(mapping.confidence), text(mapping.assessment_status), text(mapping.review_status), text(mapping.evidence_support)].filter(Boolean).join(' · ')}</p>
        </div>)}
      </div>
    </PresentationCard>}
    {!!sigma.length && <PresentationCard title="Sigma · từ response LLM" testId="live-sigma">
      {sigma.map((rule, index) => <p key={index} className="text-[11px] font-mono break-all text-soc-text">{rule}</p>)}
    </PresentationCard>}
    {!!containment.length && <PresentationCard title="Khuyến nghị xử lý / điều tra tiếp (dự thảo)" testId="live-containment">
      <ul className="list-disc pl-4 space-y-1 text-[11px] text-soc-text">
        {containment.map((item, index) => <li key={index}>{item}</li>)}
      </ul>
    </PresentationCard>}
    {!!limits.length && <section className="rounded-xl border border-amber-500/25 bg-amber-500/10 p-3 space-y-2" data-testid="live-limitations">
      <h3 className="text-xs font-semibold text-soc-warning">Giới hạn kết luận</h3>
      {limits.map((claim, index) => <p key={index} className="text-[11px] leading-relaxed text-soc-muted">{claim}</p>)}
    </section>}
    {compact && text(report.executive_summary) && <details className="glass-card border rounded-xl p-3 text-[11px]">
      <summary className="cursor-pointer text-soc-accent font-medium">Tóm tắt điều hành</summary>
      <p className="mt-2 whitespace-pre-wrap leading-relaxed text-soc-text">{report.executive_summary}</p>
    </details>}
    {compact && text(report.technical_analysis) && <details className="glass-card border rounded-xl p-3 text-[11px]">
      <summary className="cursor-pointer text-soc-accent font-medium">Phân tích đầy đủ</summary>
      <p className="mt-2 whitespace-pre-wrap leading-relaxed text-soc-text">{report.technical_analysis}</p>
    </details>}
  </div>;
}
