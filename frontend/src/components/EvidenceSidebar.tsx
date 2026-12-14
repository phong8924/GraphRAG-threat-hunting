import React from 'react';
import { DatabaseIcon, ShieldIcon, CheckCircleIcon } from './SvgIcons';
import { EvidenceItem } from '../types';
import { boundSourcePresentation, ExperimentalResponse } from '../experimentalState';
import { ExperimentalDetails } from './ExperimentalResult';
import { EvidenceSourceCard, sourceStatus } from './SourcePresentation';

interface Props {
  selectedNode: any | null;
  evidenceItems: EvidenceItem[];
  theme: 'dark' | 'light';
  experimental?: { response: ExperimentalResponse | null };
}

export const EvidenceSidebar: React.FC<Props> = ({ selectedNode, evidenceItems, experimental }) => {
  const overview = boundSourcePresentation(experimental?.response || null);
  const scalarProperties = selectedNode?.properties
    ? Object.entries(selectedNode.properties).filter(([, v]) => v !== null && v !== undefined && typeof v !== 'object')
    : [];
  const structuredProperties = selectedNode?.properties
    ? Object.fromEntries(Object.entries(selectedNode.properties).filter(([, v]) => v !== null && typeof v === 'object'))
    : {};
  const hasStructuredProps = Object.keys(structuredProperties).length > 0;
  const nodeEvidenceIds = new Set<string>(
    Array.isArray(selectedNode?.properties?.evidence_ids) ? selectedNode.properties.evidence_ids : [],
  );

  return (
    <div className="flex flex-col h-full min-h-0 min-w-0 glass-panel border-r overflow-hidden transition-colors duration-200 text-soc-text">
      {/* Header */}
      <div className="shrink-0 min-w-0 p-3.5 border-b flex flex-wrap items-center justify-between" style={{ borderColor: 'var(--border-glass)' }}>
        <div className="flex items-center gap-2">
          <DatabaseIcon className="w-4 h-4 text-soc-accent" />
          <h2 className="font-semibold text-xs tracking-wider uppercase font-mono text-soc-text">PHÁP Y &amp; BẰNG CHỨNG</h2>
        </div>
        {selectedNode && (
          <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/15 text-soc-accent border border-cyan-500/35 uppercase font-semibold">
            {selectedNode.type}
          </span>
        )}
      </div>

      {/* Content Body */}
      <div className="pane-scroll flex-1 min-h-0 min-w-0 overflow-y-auto p-3.5 space-y-4 text-xs select-text" data-testid="evidence-feed" role="region" aria-label="Bằng chứng và provenance" tabIndex={0}>
        {experimental && overview ? <div className="space-y-3" data-testid="scenario-evidence-overview">
          <div className="rounded-xl border border-cyan-500/25 bg-cyan-500/10 p-3 space-y-1">
            <p className="text-xs font-semibold text-soc-text">{overview.title}</p>
            <p className="text-[10px] text-soc-muted">Toàn bộ {overview.evidence_cards.length} nhóm bằng chứng của kịch bản · nhấp node trên đồ thị để kiểm tra nguồn (nhấp nền trống để bỏ chọn).</p>
          </div>
          {selectedNode && <div className="glass-card rounded-xl border p-3 space-y-2">
            <p className="text-soc-accent font-semibold break-words">Đã chọn: {selectedNode.label}</p>
            <p className="text-[10px] text-soc-muted">{selectedNode.type} · {sourceStatus(selectedNode.status)}</p>
            <ExperimentalDetails title="Nguồn và thuộc tính thực thể" value={selectedNode} />
          </div>}
          {overview.evidence_cards.map(card => <EvidenceSourceCard key={card.evidence_id}
            title={card.title} summary={card.summary} status={sourceStatus(card.status)}
            references={card.source_references} pointer={card.json_pointer} testId="overview-evidence-card">
            <p className="mt-2 text-soc-muted">{card.observation_count} bản ghi · {card.event_ids.map(id => `Event ${id}`).join(' · ')}</p>
          </EvidenceSourceCard>)}
          <ExperimentalDetails title={`Nguồn của lượt truy xuất riêng (${experimental.response?.evidence_contract?.units?.length || 0} objects)`} value={experimental.response?.evidence_contract} />
        </div> : experimental?.response?.outcome === 'abstain' && experimental.response.provenance.mode === 'offline_source_review' ?
        <div className="rounded-xl border p-4 space-y-2 glass-card"><p className="font-semibold text-soc-accent">Bắt đầu từ một kịch bản demo</p>
          <p className="text-[11px] text-soc-muted leading-relaxed">Bấm Demo MSHTA, Xác thực AD hoặc Regsvr32 ở cột bên phải. Bằng chứng có trích dẫn sẽ xuất hiện tại đây.</p></div> : experimental ? <div className="space-y-3 select-text" data-testid="experimental-evidence">
          <p className="text-soc-muted text-[10px]">Bằng chứng theo từng lượt.</p>
          {!experimental.response && <p className="text-soc-muted">Chưa có bằng chứng của lượt đang chọn.</p>}
          {experimental.response && <>
            {experimental.response.benchmark_v15?.context_scope === 'preflight_only' &&
              <p className="text-soc-warning text-xs" data-testid="benchmark-preflight-evidence">
                Bằng chứng preflight · chưa gửi cho LLM.
              </p>}
            <p className="text-soc-accent font-medium break-words">{experimental.response.request.query}</p>
            <p className="text-[10px] break-all text-soc-muted">{experimental.response.provenance.mode} · {experimental.response.request.branch.toUpperCase()}</p>
            {experimental.response.outcome === 'abstain' && <p className="text-soc-warning font-medium">Query abstain. Context truy xuất dưới đây chưa đủ để tạo câu trả lời.</p>}
            {selectedNode && <ExperimentalDetails title={`Thực thể đã chọn: ${selectedNode.label}`} value={selectedNode} />}
            {!(experimental.response.evidence_contract?.units || []).length &&
              <p className="text-soc-muted" data-testid="evidence-empty">Lượt này không có đoạn bằng chứng đã lưu.</p>}
            {(experimental.response.evidence_contract?.units || []).map((unit: any, index: number) => <div
              key={`${unit.origin.kind}-${unit.origin.item_id}-${index}`} className="glass-card border rounded-xl p-3 space-y-2" data-testid="evidence-unit">
              <p className="font-mono text-[10px] text-soc-accent break-all">{unit.origin.kind} · {unit.origin.item_id}</p>
              {unit.title && <p className="text-xs font-semibold">{unit.title}</p>}
              <p className="text-[10px] text-soc-muted">{sourceStatus(unit.status)} · {unit.source.json_pointer || 'Không có pointer'}</p>
              <p className="font-semibold text-soc-warning">{unit.evidence_layer === 'cti_context' ? 'CTI report · bối cảnh bên ngoài' : unit.evidence_layer === 'inferred_correlation' ? 'Correlation · inferred' : unit.evidence_layer || 'Nguồn từ context'}</p>
              {unit.evidence_layer === 'cti_context' && (() => {
                const source = unit.properties?.source_object?.attributes || unit.properties?.attributes || unit.properties;
                return source?.publisher && <div className="text-[10px] space-y-1 text-soc-muted">
                  <p>{source.publisher} · {source.publication_date || 'Ngày công bố chưa có'} · accessed {source.accessed_at || 'chưa có'}</p>
                  {typeof source.url === 'string' && /^https?:\/\//.test(source.url) && <a href={source.url} target="_blank" rel="noreferrer"
                    className="text-soc-accent underline break-all">Nguồn CTI: {source.url}</a>}
                </div>;
              })()}
              <p className="whitespace-pre-wrap break-words text-[11px] text-soc-text">{unit.text}</p>
              {(unit.source_references || []).map((ref: any, i: number) => <p className="text-[10px] font-mono break-all text-soc-muted" key={i}>{ref.source_file} · {ref.raw_record_ref}</p>)}
              <ExperimentalDetails title="Original fields và source provenance" value={{ ...unit,
                source_ground_truth: experimental.response?.evidence_contract?.source_ground_truth }} />
            </div>)}
            <ExperimentalDetails title="Supplied context của lượt này" value={experimental.response.context} />
          </>}
        </div> : (
          <div className="space-y-4">
            {/* Selected Node Card (when a graph node is selected) */}
            {selectedNode ? (
              <div className="glass-card border rounded-xl p-3 space-y-2.5">
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-amber-400 animate-pulse" />
                  <span className="font-semibold text-sm truncate text-soc-text">{selectedNode.label}</span>
                </div>

                <div>
                  <span className="text-[10px] text-soc-muted block mb-0.5 uppercase tracking-wider font-mono">Định danh (Node ID):</span>
                  <code className="text-[10px] text-soc-accent soc-subtle px-2 py-1 rounded block break-all font-mono border">
                    {selectedNode.id}
                  </code>
                </div>

                {scalarProperties.length > 0 && (
                  <div>
                    <span className="text-[10px] text-soc-muted block mb-1 uppercase tracking-wider font-mono">Thuộc tính (Attributes):</span>
                    <div className="soc-subtle border rounded-lg p-2 space-y-1 font-mono text-[10px]">
                      {scalarProperties.map(([k, v]) => (
                        <div key={k} className="flex flex-col">
                          <span className="text-soc-muted">{k}:</span>
                          <span className="text-soc-text break-all font-medium">{String(v)}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {hasStructuredProps && (
                  <ExperimentalDetails title="Thuộc tính cấu trúc / mảng của thực thể" value={structuredProperties} />
                )}
              </div>
            ) : (
              <div className="soc-subtle border rounded-xl p-3 text-[11px] text-soc-muted">
                Nhấp vào một nút trên đồ thị để xem thuộc tính chi tiết của thực thể (nhấp vùng trống để bỏ chọn).
              </div>
            )}

            {/* Scenario Forensic Evidence Records (always accessible via keyboard/mouse) */}
            {evidenceItems.length > 0 ? (
              <div className="space-y-2">
                <div className="flex items-center justify-between text-[11px] font-mono text-soc-muted uppercase tracking-wider">
                  <span className="flex items-center gap-1.5 font-semibold">
                    <ShieldIcon className="w-3.5 h-3.5 text-soc-success" /> Bằng chứng kịch bản ({evidenceItems.length})
                  </span>
                </div>

                <div className="space-y-2">
                  {evidenceItems.map((ev) => {
                    const isLinked = selectedNode && (selectedNode.id === ev.evidence_id || nodeEvidenceIds.has(ev.evidence_id));
                    const isObserved = ev.status === 'observed';
                    return (
                      <div key={ev.evidence_id} className={`glass-card border rounded-xl p-3 space-y-2 transition ${isLinked ? 'border-cyan-500/60 ring-1 ring-cyan-500/30' : 'hover:border-cyan-500/40'}`}>
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex items-center gap-2 min-w-0">
                            <span className={`w-2 h-2 shrink-0 rounded-full ${isObserved ? 'bg-emerald-400' : 'bg-amber-400'}`} />
                            <span className="font-mono font-semibold text-soc-accent text-[11px] break-all">{ev.evidence_id}</span>
                          </div>
                          <span className={`text-[10px] shrink-0 flex items-center gap-1 font-mono ${isObserved ? 'text-soc-success' : 'text-soc-warning'}`}>
                            {isObserved && <CheckCircleIcon className="w-3 h-3" />} {sourceStatus(ev.status)}
                          </span>
                        </div>

                        <div className="text-[11px] leading-relaxed text-soc-text">{ev.summary}</div>

                        {ev.observations.length > 0 && (
                          <div className="pt-2 border-t space-y-1.5" style={{ borderColor: 'var(--border-glass)' }}>
                            <span className="text-[10px] text-soc-muted font-mono block">Nhật ký quan sát ({ev.observations.length}):</span>
                            {ev.observations.map((obs, idx) => (
                              <div key={idx} className="soc-subtle border px-2 py-1.5 rounded-md text-[10px] font-mono text-soc-text space-y-0.5">
                                <div className="flex justify-between gap-2">
                                  <span>Event ID: <strong>{obs.event_id ?? '—'}</strong></span>
                                  <span className="text-soc-accent">{obs.raw_record_ref}</span>
                                </div>
                                {obs.provider && <div className="text-soc-muted truncate">{obs.provider}</div>}
                                <div className="text-soc-muted break-all">{obs.source_file}</div>
                                {obs.timestamp && <div className="text-[9px] text-soc-muted">{obs.timestamp}</div>}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            ) : !selectedNode && (
              <div className="py-8 flex flex-col items-center justify-center text-center text-soc-muted p-4 space-y-2">
                <div className="w-10 h-10 rounded-2xl bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center mb-1">
                  <DatabaseIcon className="w-5 h-5 text-soc-accent" />
                </div>
                <p className="text-xs font-semibold text-soc-text">Chưa có dữ liệu bằng chứng</p>
                <p className="text-[11px] text-soc-muted leading-relaxed max-w-[220px]">
                  Chọn kịch bản hoặc kiểm tra kết nối backend để nạp bằng chứng pháp y.
                </p>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
