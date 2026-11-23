import React from 'react';
import { ExperimentalResponse, SourcePresentation } from '../experimentalState';

export function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.style.display = 'none';
  if (typeof document !== 'undefined' && document.body?.appendChild) {
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  } else {
    link.click();
  }
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function PresentationCard({ title, children, highlighted = false, testId }: {
  title?: string; children: React.ReactNode; highlighted?: boolean; testId?: string;
}) {
  return <section data-testid={testId} className={highlighted
    ? 'rounded-2xl border border-cyan-500/35 bg-cyan-500/10 p-4 space-y-2'
    : 'glass-card border rounded-xl p-3 space-y-2'}>
    {title && <h3 className="text-xs font-semibold text-soc-accent">{title}</h3>}{children}
  </section>;
}

export function EvidenceSourceCard({ title, summary, status, references, pointer, sourcePath, testId, children }: {
  title: string; summary?: string; status?: string;
  references: { source_file?: string; raw_record_ref?: string }[];
  pointer?: string; sourcePath?: string; testId?: string; children?: React.ReactNode;
}) {
  return <PresentationCard testId={testId}>
    <div className="flex justify-between items-start gap-2"><h4 className="text-xs font-semibold text-soc-text break-words">{title}</h4>
      {status && <span className="text-[10px] text-soc-muted shrink-0">{status}</span>}</div>
    {summary && <p className="text-[11px] leading-relaxed text-soc-muted whitespace-pre-wrap">{summary}</p>}
    {references.map((ref, i) => <p key={i} className="text-[10px] font-mono text-soc-accent break-all">{[ref.source_file, ref.raw_record_ref].filter(Boolean).join(' · ')}</p>)}
    {(pointer || sourcePath || children) && <details className="text-[10px] border-t pt-2" style={{ borderColor: 'var(--border-glass)' }}>
      <summary className="cursor-pointer text-soc-accent">Đối chiếu nguồn</summary>
      {sourcePath && <p className="mt-2 break-all text-soc-muted">{sourcePath}</p>}
      {pointer && <p className="mt-1 break-all text-soc-muted">{pointer}</p>}
      {children}
    </details>}
  </PresentationCard>;
}

export function sourceStatus(status?: string): string {
  switch (status) {
    case 'observed': return 'Quan sát';
    case 'inferred': return 'Tương quan';
    case 'candidate': return 'Ứng viên';
    case 'confirmed': return 'Đã xác nhận';
    case 'supported_by_observed_behavior': return 'Được hành vi quan sát hỗ trợ';
    case 'not_supported_by_observed_command': return 'Không được lệnh quan sát hỗ trợ';
    case 'not_assessed': return 'Chưa đánh giá';
    case 'pending_human_review':
    case 'needs_review': return 'Chờ duyệt';
    default: return status ? String(status) : 'Chưa xác định';
  }
}

export function sourceMarkdown(value: SourcePresentation): string {
  const allLimits = [...new Set([...(value.limitations || []), ...(value.source_limitations || [])])];
  return [
    `# ${value.title}`,
    '',
    'Tổng quan kịch bản từ dữ liệu nguồn · không phải câu trả lời LLM · cần người duyệt.',
    '',
    value.description,
    '',
    ...value.metrics.map(m => `- ${m.label}: ${m.value}`),
    '',
    '## Quan hệ trong dữ liệu',
    '',
    ...value.relationships.map(r => `- ${r.source} → ${r.action} → ${r.target} (${sourceStatus(r.status)}; ${r.json_pointer})`),
    '',
    '## Bằng chứng',
    '',
    ...value.evidence_cards.map(e => `- ${e.title}: ${e.summary} (${e.source_references.map(r => r.raw_record_ref).join(', ')}; ${e.json_pointer})`),
    ...(value.techniques.length ? [
      '',
      '## Đánh giá MITRE ATT&CK (ứng viên / kiểm chứng)',
      '',
      ...value.techniques.map(t => `- ${t.external_id} (${t.name}): ${sourceStatus(t.status)} · ${sourceStatus(t.evidence_support)} (${t.json_pointer})`),
    ] : []),
    '',
    '## Giới hạn',
    '',
    ...allLimits.map(text => `- ${text}`),
    '',
    `Nguồn GT: ${value.source_ground_truth.path}`,
    `SHA-256: ${value.source_ground_truth.sha256}`,
  ].join('\n');
}

export function SourcePresentationCard({ response }: { response: ExperimentalResponse }) {
  const value = response.presentation!;
  const allLimits = [...new Set([...(value.limitations || []), ...(value.source_limitations || [])])];
  const download = () => {
    triggerBlobDownload(new Blob([sourceMarkdown(value)], { type: 'text/markdown;charset=utf-8' }), `source-demo-${value.scenario_id}.md`);
  };
  return <article className="space-y-4 select-text" data-testid="source-presentation">
    <PresentationCard highlighted>
      <div className="flex items-center justify-between gap-2 text-[10px]"><span className="uppercase tracking-wider text-soc-accent font-semibold">Hồ sơ kịch bản · dữ liệu thật</span><span className="text-soc-muted">{response.request.branch.toUpperCase()}</span></div>
      <h2 className="font-semibold text-lg leading-snug text-soc-text">{value.title}</h2>
      <p className="text-xs leading-relaxed text-soc-muted">{value.description}</p>
      <p className="text-[10px] text-soc-warning font-medium">Tổng quan offline từ nguồn cố định · chưa gọi LLM · cần người duyệt ({sourceStatus(value.review_status)})</p>
    </PresentationCard>
    <div className="grid grid-cols-2 gap-2">{value.metrics.map(m => <div key={m.label} className="glass-card rounded-xl border p-3">
      <div className="text-xl font-semibold text-soc-accent">{m.value}</div><div className="text-[10px] text-soc-muted mt-1">{m.label}</div>
    </div>)}</div>
    <section className="space-y-2"><h3 className="text-xs font-semibold text-soc-text">Quan hệ trong dữ liệu</h3>
      {value.relationships.map((r, i) => <div key={r.relationship_id} className="glass-card border rounded-xl p-3 flex gap-3">
        <span className="shrink-0 flex items-center justify-center rounded-full bg-cyan-500/15 text-soc-accent w-6 h-6 text-[10px] font-semibold">{i + 1}</span>
        <div className="min-w-0 space-y-1"><p className="text-xs break-words text-soc-text"><strong>{r.source}</strong><span className="text-soc-muted"> → {r.action} → </span><strong>{r.target}</strong></p>
          <p className="text-[10px] text-soc-muted">{sourceStatus(r.status)} · {r.source_references.map(ref => ref.raw_record_ref).slice(0, 3).join(' · ')}</p></div>
      </div>)}
    </section>
    {value.techniques.length > 0 && <section className="space-y-2"><h3 className="text-xs font-semibold text-soc-text">MITRE ATT&amp;CK · ánh xạ từ nguồn</h3>
      <div className="flex flex-wrap gap-2">{value.techniques.map(t => {
        const positive = t.evidence_support === 'supported_by_observed_behavior';
        return <span key={t.external_id} className={`border rounded-lg px-2 py-1 text-[10px] ${positive ? 'border-amber-500/35 bg-amber-500/10 text-soc-warning' : 'soc-subtle text-soc-muted'}`} title={`${t.name} · ${sourceStatus(t.evidence_support)}`}>
          {t.external_id} · {sourceStatus(t.status)}{!positive ? ` (${sourceStatus(t.evidence_support)})` : ''}
        </span>;
      })}</div>
    </section>}
    {allLimits.length > 0 && <section className="rounded-xl border border-amber-500/25 bg-amber-500/10 p-3 space-y-2"><h3 className="text-xs font-semibold text-soc-warning">Giới hạn kết luận</h3>
      {allLimits.map(text => <p key={text} className="text-[11px] leading-relaxed text-soc-muted">{text}</p>)}
    </section>}
    <p className="text-[10px] text-soc-muted">Số liệu trên thuộc toàn bộ hồ sơ kịch bản. Kết quả truy xuất cho câu hỏi bên dưới được giữ riêng; bản ghi nguồn có thể là hai góc nhìn của cùng một sự kiện.</p>
    <details className="glass-card border rounded-xl p-3 text-[10px]"><summary className="cursor-pointer text-soc-accent font-medium">Câu hỏi và nguồn của lượt truy xuất</summary>
      <p className="mt-2 whitespace-pre-wrap text-soc-text">{response.request.query}</p><p className="mt-2 text-soc-muted">{response.context?.retrieval?.hits?.length || 0} chunks · {response.context?.traversal?.nodes?.length || 0} nodes · BM25 / JSON graph</p>
      <p className="mt-2 break-all text-soc-muted">GT: {value.source_ground_truth.path}</p><p className="mt-1 break-all text-soc-muted">SHA-256: {value.source_ground_truth.sha256}</p>
    </details>
    <button type="button" onClick={download} className="rounded-lg border border-cyan-500/40 text-soc-accent hover:bg-cyan-500/10 px-3 py-2 text-[11px] font-medium transition">Tải bản trình bày có dẫn nguồn</button>
  </article>;
}
