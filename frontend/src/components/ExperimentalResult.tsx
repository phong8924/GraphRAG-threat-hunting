import React from 'react';
import { acceptedExperimentalDraft, boundSourcePresentation, ExperimentalResponse, experimentalStatus } from '../experimentalState';
import { SourcePresentationCard, triggerBlobDownload } from './SourcePresentation';
import { LiveReport } from './LiveReport';

const escapeCell = (val: unknown): string => String(val ?? '').replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/`/g, "'").replace(/\r?\n/g, ' ');

export function experimentalDraftMarkdown(response: ExperimentalResponse): string {
  const report = response.report || {};
  const lines: string[] = [
    '# BẢN NHÁP ĐIỀU TRA (EXPERIMENTAL) — CẦN HUMAN REVIEW',
    '',
    `- **Kịch bản:** ${response.request.scenario_id}`,
    `- **Nhánh:** ${response.request.branch.toUpperCase()}`,
    `- **Câu hỏi:** ${response.request.query}`,
    `- **Nguồn chạy:** ${response.provenance.mode}`,
    `- **Trạng thái:** ${response.outcome} (validation: ${response.validation?.status || 'chưa rõ'})`,
    ...(response.configuration?.model?.model_name ? [`- **Model:** ${response.configuration.model.model_name}`] : []),
    ...(report.verdict ? [`- **Đánh giá dự thảo:** ${report.verdict}`] : []),
    '',
    '> Lưu ý: Đây là bản nháp cần người dùng duyệt độc lập; `accepted_draft` chỉ xác nhận kiểm tra cấu trúc, không chứng nhận độ chính xác ngữ nghĩa.',
  ];
  if (report.direct_answer) {
    lines.push('', '## 1. Câu trả lời trực tiếp', '', String(report.direct_answer));
  }
  if (report.executive_summary) {
    lines.push('', '## 2. Tóm tắt', '', String(report.executive_summary));
  }
  if (report.technical_analysis) {
    lines.push('', '## 3. Phân tích kỹ thuật', '', String(report.technical_analysis));
  }
  if (Array.isArray(report.attack_chain) && report.attack_chain.length > 0) {
    lines.push('', '## 4. Các bước quan hệ (Attack Chain)', '', '| Bước | Nguồn | Hành vi | Đích | Citation |', '| :---: | :--- | :--- | :--- | :--- |');
    for (const s of report.attack_chain) {
      lines.push(`| ${escapeCell(s.step_number)} | ${escapeCell(s.source_entity)} | ${escapeCell(s.action)} | ${escapeCell(s.target_entity)} | \`${escapeCell(s.evidence_ref)}\` |`);
    }
  }
  if (Array.isArray(report.mitre_mappings) && report.mitre_mappings.length > 0) {
    lines.push('', '## 5. Ánh xạ MITRE ATT&CK', '');
    for (const m of report.mitre_mappings) {
      lines.push(`- **${m.technique_id} · ${m.technique_name}** (${[m.confidence, m.assessment_status, m.evidence_support].filter(Boolean).join(' · ')}): ${m.rationale || ''}`);
    }
  }
  if (Array.isArray(report.sigma_matches) && report.sigma_matches.length > 0) {
    lines.push('', '## 6. Sigma Rules', '', ...report.sigma_matches.map((r: string) => `- \`${r}\``));
  }
  if (Array.isArray(report.containment_recommendations) && report.containment_recommendations.length > 0) {
    lines.push('', '## 7. Khuyến nghị điều tra / xử lý tiếp', '', ...report.containment_recommendations.map((c: string) => `- ${c}`));
  }
  if (Array.isArray(report.unverified_claims) && report.unverified_claims.length > 0) {
    lines.push('', '## 8. Giới hạn kết luận (Unverified Claims)', '', ...report.unverified_claims.map((c: string) => `- ${c}`));
  }
  if (Array.isArray(report.evidence_refs) && report.evidence_refs.length > 0) {
    lines.push('', '## 9. Citations', '', ...report.evidence_refs.map((r: string) => `- \`${r}\``));
  }
  return lines.join('\n');
}

export function ExperimentalDetails({ title, value }: { title: string; value: unknown }) {
  return <details className="glass-card border rounded-lg p-2 text-[10px] min-w-0">
    <summary className="cursor-pointer text-soc-accent font-medium">{title}</summary>
    <pre className="min-w-0 whitespace-pre-wrap break-all mt-2 select-text text-soc-muted">{JSON.stringify(value, null, 2)}</pre>
  </details>;
}

export function ExperimentalResult({ response }: { response: ExperimentalResponse }) {
  if (response.outcome === 'abstain' && response.provenance.mode === 'offline_source_review') {
    return <div className="glass-card border rounded-2xl p-4 space-y-3" data-testid="source-scope-help">
      <h2 className="font-semibold text-soc-text">Cùng khám phá một kịch bản có sẵn</h2>
      <p className="text-xs text-soc-muted leading-relaxed">Câu hỏi này chưa gắn với nguồn điều tra của kịch bản. Chọn một trong ba nút Demo phía trên để xem ngay bằng chứng và đồ thị, hoặc nhắc tới mshta.exe, regsvr32.exe hay PurpleSharp trong câu hỏi.</p>
      <p className="text-[10px] text-soc-warning font-medium">Chưa tạo kết luận an ninh · không gọi LLM</p>
    </div>;
  }
  if (boundSourcePresentation(response)) {
    return <SourcePresentationCard response={response} />;
  }
  const accepted = acceptedExperimentalDraft(response);
  const saved = response.display_origin === 'saved' || response.provenance.mode === 'saved_experimental_replay';
  const reread = response.display_origin === 'current_session' || (!response.display_origin && response.provenance.display_source?.startsWith('current_session_result'));
  const reasons = response.result.abstention_stage === 'context_budget' ? ['context_budget_exceeded'] :
    response.gate?.reason_codes || response.scope?.reason_codes || [];
  const providerErr = response.result.provider_error;
  const persistenceErr = response.result.persistence_error;
  const downloadJson = () => {
    triggerBlobDownload(
      new Blob([JSON.stringify(response, null, 2)], { type: 'application/json;charset=utf-8' }),
      `experimental-${response.provenance.mode}-${response.request.branch}-${response.outcome}.json`,
    );
  };
  const downloadMd = () => {
    if (!accepted) return;
    triggerBlobDownload(
      new Blob([experimentalDraftMarkdown(response)], { type: 'text/markdown;charset=utf-8' }),
      `experimental-draft-${response.request.scenario_id}-${response.request.branch}.md`,
    );
  };
  return <div className="space-y-3 select-text break-words text-soc-text" data-testid="experimental-result">
    <div className="glass-card border rounded-xl p-3 space-y-2 text-xs">
      <p className="text-soc-accent font-mono font-semibold">{response.request.branch.toUpperCase()} · {response.request.scenario_id}</p>
      {!response.display_compact && <p className="whitespace-pre-wrap text-soc-text">{response.request.query}</p>}
      <h2 className={accepted ? 'text-soc-success font-semibold' : 'text-soc-warning font-semibold'} data-testid="experimental-outcome">{experimentalStatus(response)}</h2>
      <p className="rounded-lg border border-cyan-500/25 bg-cyan-500/10 p-2 text-[11px] text-soc-accent" data-testid="response-origin">
        {saved ? 'Kết quả LLM đã lưu · đọc lại · 0 API calls' : reread ? 'Kết quả trong phiên hiện tại · đọc lại · 0 API calls' : response.generation_evidence?.new_llm_response ? 'Phản hồi LLM mới' : 'Kết quả của lượt xử lý'}
        {response.configuration?.model?.model_name && <span className="block text-[10px] text-soc-muted">Model lúc sinh: {response.configuration.model.model_name}</span>}
      </p>
      {!response.display_compact && <p className="text-[10px] text-soc-muted break-all">Nguồn: {response.provenance.mode} · {response.provenance.mode === 'saved_experimental_replay'
        ? `Replay: 0 request mới; lịch sử ${response.provenance.historical_llm_http_attempts} attempt`
        : saved || reread ? `Đọc lại: 0 request mới; lần sinh gốc ${response.result.llm_http_attempts ?? 0} LLM HTTP attempts`
        : `Lượt này: ${response.result.llm_http_attempts ?? 0} LLM HTTP attempts`} · Cần human review.</p>}
      {response.provenance.source_generation_profile && <p className="text-[10px] text-soc-warning">Kết quả lịch sử: {response.provenance.source_generation_profile} · validator lúc sinh: {response.provenance.historical_validator_policy?.policy_id}. Giữ nguyên validation và trạng thái lúc sinh.</p>}
      {response.source_review && <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 p-2 text-[10px] space-y-1" role="note" data-testid="source-review-banner">
        <p className="font-semibold text-soc-warning">Ghi chú đối chiếu nguồn ({response.source_review.separate_review_status}):</p>
        <p className="text-soc-text leading-relaxed">{response.source_review.finding}</p>
      </div>}
      {providerErr && <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 p-2 text-[10px] text-soc-danger">
        Lỗi Provider: {providerErr.kind || 'provider_error'}{providerErr.http_status != null ? ` (HTTP ${providerErr.http_status})` : ''}
        {providerErr.retry_after_seconds != null ? ` · Retry-After: ${providerErr.retry_after_seconds}s` : ''} · Không tự retry/fallback.
      </div>}
      {persistenceErr && <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 p-2 text-[10px] text-soc-danger">
        Lỗi lưu trữ (stage: {persistenceErr.stage || 'unknown'}{persistenceErr.error_type ? `, ${persistenceErr.error_type}` : ''}{persistenceErr.errno != null ? `, errno=${persistenceErr.errno}` : ''}).
      </div>}
      {!response.display_compact && <p className="text-[10px] text-soc-muted">Eligibility: {response.eligibility?.decision || response.result.eligibility_decision || response.gate?.decision || response.scope?.decision || 'not_assessed'} · stage: {response.result.abstention_stage || '—'}</p>}
      {!!reasons.length && <p className="text-[10px] break-all text-soc-muted">Lý do: {reasons.join(', ')}</p>}
      <div className="flex flex-wrap gap-3 pt-1">
        {accepted && <button type="button" onClick={downloadMd} className="text-soc-accent underline text-[10px] font-medium">Xuất MD (draft)</button>}
        <button type="button" onClick={downloadJson} className="text-soc-accent underline text-[10px] font-medium">{accepted ? 'Tải JSON (draft + provenance)' : 'Tải diagnostic JSON'}</button>
      </div>
    </div>
    {accepted && <article className="space-y-3" data-testid="accepted-answer">
      <h3 className="font-semibold text-soc-success">{response.provenance.source_generation_profile ? 'Historical accepted draft · validation lúc sinh · chưa human-approved' : 'Accepted draft · chưa human-approved'}</h3>
      {!saved && !reread && response.generation_evidence?.new_llm_response && <p className="text-[10px] text-soc-accent" data-testid="fresh-llm-evidence">
        LLM trả lời mới · không phải historical replay
      </p>}
      <LiveReport response={response} />
      <ExperimentalDetails title="Chi tiết draft và citations" value={response.report} />
    </article>}
    {response.diagnostic && <ExperimentalDetails title="Rejected diagnostic — không phải accepted answer" value={response.diagnostic} />}
    {response.revalidation && <ExperimentalDetails title={`Revalidation offline riêng · ${response.revalidation.validator_policy_id} · ${response.revalidation.status} · không generation mới`} value={response.revalidation} />}
    {response.result.provider_error && <ExperimentalDetails title="Provider error — không retry/fallback" value={response.result.provider_error} />}
    <ExperimentalDetails title="Chi tiết kỹ thuật của response" value={{ scope: response.scope, gate: response.gate,
      eligibility: response.eligibility, validation: response.validation, result: response.result,
      configuration: response.configuration, provenance: response.provenance, messages: response.messages }} />
  </div>;
}
