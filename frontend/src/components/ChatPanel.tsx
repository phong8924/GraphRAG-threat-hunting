import React, { useRef, useState } from 'react';
import { PaneDivider } from './PaneDivider';
import { DEFAULT_SETTINGS_RATIO, DIVIDER_SIZE, MIN_ANSWER_HEIGHT, MIN_SETTINGS_HEIGHT, clamp, settingsPixels } from '../splitLayout';
import { usePaneSize } from '../usePaneSize';
import { TerminalIcon, SendIcon, DownloadIcon, CheckCircleIcon, AlertTriangleIcon, SparklesIcon, ShieldIcon } from './SvgIcons';
import { HuntResponse, ScenarioInfo } from '../types';
import { canExportAcceptedDraft, exportFilename, isRejected, responseMessage } from '../reportState';
import { ExperimentalResponse } from '../experimentalState';
import { ExperimentalBranch, ExperimentalConfiguration, ExperimentalPreset } from '../experimentalDashboard';
import { ExperimentalDetails, ExperimentalResult } from './ExperimentalResult';
import { triggerBlobDownload } from './SourcePresentation';

export interface ExperimentalChat {
  configuration: ExperimentalConfiguration | null;
  response: ExperimentalResponse | null;
  branch: ExperimentalBranch;
  query: string;
  liveEnabled: boolean;
  error: string | null;
  onBranchChange: (value: ExperimentalBranch) => void;
  onQueryChange: (value: string) => void;
  onPreset: (value: ExperimentalPreset) => void;
  onLiveChange: (value: boolean) => void;
  onHunt: (query: string) => Promise<void>;
  onReplay: (preset: ExperimentalPreset) => Promise<void>;
  onDemo?: (preset: ExperimentalPreset) => Promise<void>;
  onProfileChange?: (profile: string) => Promise<void>;
  savedView?: boolean;
  onSavedView?: () => Promise<void>;
  onExitSavedView?: () => void;
}

interface Props {
  settingsRatio?: number;
  onSettingsRatioChange?: (value: number) => void;
  scenarios: ScenarioInfo[];
  selectedScenario: string;
  onSelectScenario: (scenId: string) => void;
  onHunt: (query: string, enforceGate: boolean, useLLM: boolean) => Promise<HuntResponse | null>;
  isLoading: boolean;
  theme: 'dark' | 'light';
  initialResponse?: HuntResponse;
  initialQuery?: string;
  mode?: 'legacy' | 'experimental';
  onModeChange?: (value: 'legacy' | 'experimental') => void;
  experimental?: ExperimentalChat;
}

interface ChatMessage {
  id: string;
  sender: 'user' | 'assistant';
  text: string;
  response?: HuntResponse;
  isError?: boolean;
  timestamp: string;
}

const escapeTableCell = (value: unknown): string =>
  String(value ?? '').replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/`/g, "'").replace(/\r?\n/g, ' ');

export const ChatPanel: React.FC<Props> = ({
  scenarios,
  selectedScenario,
  onSelectScenario,
  onHunt,
  isLoading,
  initialResponse,
  initialQuery = '',
  mode = 'legacy',
  onModeChange,
  experimental,
  settingsRatio,
  onSettingsRatioChange,
}) => {
  const [localRatio, setLocalRatio] = useState(DEFAULT_SETTINGS_RATIO);
  const splitRef = useRef<HTMLDivElement>(null);
  const splitHeight = usePaneSize(splitRef, 'height', 400);
  const available = Math.max(MIN_SETTINGS_HEIGHT + MIN_ANSWER_HEIGHT, splitHeight - DIVIDER_SIZE);
  const settingsHeight = settingsPixels(settingsRatio ?? localRatio, available);
  const changeRatio = onSettingsRatioChange ?? setLocalRatio;
  const [query, setQuery] = useState(initialQuery);
  const [enforceGate, setEnforceGate] = useState(true);
  const [useLLM, setUseLLM] = useState(false);
  const [showSuggestions, setShowSuggestions] = useState(false);
  const [showDetailsMap, setShowDetailsMap] = useState<Record<string, boolean>>({});
  const sourceReview = experimental?.configuration?.runtime_mode === 'offline_source_review';
  const savedStudyViewer = experimental?.configuration?.saved_study_viewer === true;
  const [messages, setMessages] = useState<ChatMessage[]>(initialResponse ? [
    { id: 'replay-user', sender: 'user', text: initialResponse.query, timestamp: 'REPLAY' },
    { id: 'replay-response', sender: 'assistant', text: responseMessage(initialResponse), response: initialResponse, timestamp: 'REPLAY' },
  ] : [
    {
      id: 'welcome',
      sender: 'assistant',
      text: 'Xin chào Chuyên viên SOC! Tôi là Trợ lý Truy tìm Mối đe dọa (Threat Hunting Co-Pilot) kết hợp RAG, GraphRAG và LLM. Hãy chọn kịch bản và nhập câu hỏi điều tra.',
      timestamp: new Date().toLocaleTimeString(),
    },
  ]);

  const quickQueries: Record<string, string[]> = {
    'mshta-powershell': [
      'Which process chain led to powershell.exe in the reviewed evidence?',
      'Kỹ thuật MITRE ATT&CK nào được ánh xạ cho hành vi của mshta?',
      'Cmdlet nào đã chạy thành công bên trong PowerShell?',
    ],
    'purplesharp-ad': [
      'Which command line parameters were passed to PurpleSharp.exe?',
      'Những tài khoản người dùng Active Directory nào bị nhắm tới?',
      'Mật khẩu của tài khoản Administrator có bị lộ không?',
    ],
    'regsvr32-c2': [
      'To which remote IP address and port did regsvr32.exe connect?',
      'Kỹ thuật Squiblydoo lợi dụng binary nào để tải file .sct từ xa?',
      'Nội dung mã nguồn chi tiết bên trong file launcher.sct là gì?',
    ],
  };

  const handleSend = async (textToSend?: string) => {
    const q = (textToSend ?? (experimental ? experimental.query : query)).trim();
    if (!q || isLoading) return;
    if (experimental) { await experimental.onHunt(q); return; }

    const userMsg: ChatMessage = {
      id: `user-${Date.now()}`,
      sender: 'user',
      text: q,
      timestamp: new Date().toLocaleTimeString(),
    };
    setMessages((prev) => [...prev, userMsg]);
    if (!textToSend) setQuery('');

    const res = await onHunt(q, enforceGate, useLLM);
    if (res) {
      const botMsg: ChatMessage = {
        id: `bot-${Date.now()}`,
        sender: 'assistant',
        text: responseMessage(res),
        response: res,
        timestamp: new Date().toLocaleTimeString(),
      };
      setMessages((prev) => [...prev, botMsg]);
    } else {
      setMessages((prev) => [
        ...prev,
        {
          id: `err-${Date.now()}`,
          sender: 'assistant',
          text: 'Không nhận được phản hồi hợp lệ từ backend cho truy vấn vừa gửi. Kiểm tra thông báo lỗi trên thanh tiêu đề hoặc chạy scripts/check_installation.py.',
          isError: true,
          timestamp: new Date().toLocaleTimeString(),
        },
      ]);
      if (!textToSend) setQuery(q);
    }
  };

  const downloadJsonReport = (response: HuntResponse) => {
    triggerBlobDownload(
      new Blob([JSON.stringify(response, null, 2)], { type: 'application/json;charset=utf-8' }),
      exportFilename(response, 'json'),
    );
  };

  const downloadMarkdownReport = (res: HuntResponse) => {
    if (!canExportAcceptedDraft(res)) return;
    const report = res.report;
    const lines = [
      `# BẢN NHÁP ĐIỀU TRA — CẦN HUMAN REVIEW`,
      ...(res.replay ? [`**REPLAY/MOCK:** ${res.replay.mode}; nguồn ${res.replay.source_file}; không phải lượt gọi live mới.  `] : []),
      `**Kịch bản:** ${res.scenario_id}  `,
      `**Truy vấn của chuyên viên:** "${res.query}"  `,
      `**Thời gian lập báo cáo (UTC):** ${new Date().toISOString()}  `,
      `**Trạng thái request:** ${res.status}  `,
      `**Gate:** ${res.gate_decision?.decision || 'chưa đánh giá'}  `,
      `**Nguồn:** ${res.execution?.source || report?.ai_engine || 'chưa xác định'}  `,
      `**Validation:** ${res.validation?.status || 'chưa đánh giá'} (${res.validation?.scope || 'chưa rõ'})  `,
      `**Giới hạn:** Narrative và verdict chưa được xác minh semantic support, cần người dùng duyệt.  `,
      `**Provider:** ${res.provider_error?.kind || 'không ghi nhận lỗi'} ${res.provider_error?.http_status || ''}  `,
      ``,
      `---`,
      `## 1. KẾT LUẬN ĐIỀU HÀNH (EXECUTIVE VERDICT)`,
      `**Đánh giá dự thảo:** ${report?.verdict || 'CHƯA ĐÁNH GIÁ'}  `,
      ...(report?.direct_answer ? [`**Câu trả lời trực tiếp:** ${report.direct_answer}  `] : []),
      `**Tóm tắt:** ${report?.executive_summary || 'Chưa có phân tích.'}`,
    ];

    if (report?.technical_analysis) {
      lines.push(``, `## 2. PHÂN TÍCH KỸ THUẬT`, report.technical_analysis);
    }

    lines.push(``, `## 3. CHUỖI TẤN CÔNG (ATTACK CHAIN)`);
    if (report?.attack_chain && report.attack_chain.length > 0) {
      lines.push(`| Bước | Thực thể nguồn | Hành vi | Thực thể đích | Mã bằng chứng (Evidence Ref) |`);
      lines.push(`| :---: | :--- | :--- | :--- | :--- |`);
      report.attack_chain.forEach((s) => {
        lines.push(`| ${escapeTableCell(s.step_number)} | \`${escapeTableCell(s.source_entity)}\` | ${escapeTableCell(s.action)} | \`${escapeTableCell(s.target_entity)}\` | \`${escapeTableCell(s.evidence_ref)}\` |`);
      });
    } else {
      lines.push(`*Không có chuỗi bước tấn công nào được xác nhận thêm.*`);
    }

    if (report?.mitre_mappings && report.mitre_mappings.length > 0) {
      lines.push(``, `## 4. ÁNH XẠ KỸ THUẬT MITRE ATT&CK`);
      report.mitre_mappings.forEach((m) => {
        lines.push(`- **${m.technique_id} - ${m.technique_name}** (${m.confidence}; ${m.evidence_support || 'unverified'}; ${m.assessment_status || 'chưa duyệt'})`);
        lines.push(`  * Căn cứ: ${m.rationale}`);
      });
    }

    if (report?.sigma_matches && report.sigma_matches.length > 0) {
      lines.push(``, `## 5. SIGMA RULES`, ...report.sigma_matches.map((r) => `- \`${r}\``));
    }

    if (report?.containment_recommendations && report.containment_recommendations.length > 0) {
      lines.push(``, `## 6. KHUYẾN NGHỊ ĐIỀU TRA / XỬ LÝ TIẾP`, ...report.containment_recommendations.map((c) => `- ${c}`));
    }

    if (report?.unverified_claims && report.unverified_claims.length > 0) {
      lines.push(``, `## 7. CÁC ĐIỂM NGHI VẤN CHƯA THỂ XÁC MINH (UNVERIFIED CLAIMS)`);
      report.unverified_claims.forEach((c) => {
        lines.push(`- ⚠️ ${c}`);
      });
    }

    if (report?.evidence_refs && report.evidence_refs.length > 0) {
      lines.push(``, `## 8. DANH SÁCH CITATIONS`, ...report.evidence_refs.map((r) => `- \`${r}\``));
    }

    if (res.validation?.reference_checks && res.validation.reference_checks.length > 0) {
      lines.push(``, `## KIỂM TRA REFERENCE (không xác minh toàn bộ narrative)`);
      res.validation.reference_checks.forEach((c) => lines.push(`- ${c.reference}: ${c.status}`));
    }
    lines.push(``, `---`, `*Báo cáo được trích xuất tự động từ Hệ thống SOC Threat Hunting Workbench (RAG + GraphRAG + LLM).*`);

    triggerBlobDownload(new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' }), exportFilename(res, 'md'));
  };

  return (
    <div className="flex flex-col h-full min-h-0 min-w-0 glass-panel border-l overflow-hidden transition-colors duration-200 text-soc-text">
      <div ref={splitRef} className="flex-1 min-w-0 grid overflow-hidden" style={{ minHeight: MIN_SETTINGS_HEIGHT + MIN_ANSWER_HEIGHT + DIVIDER_SIZE,
        gridTemplateRows: `${settingsHeight}px ${DIVIDER_SIZE}px minmax(${MIN_ANSWER_HEIGHT}px, 1fr)` }}>
      {/* Header / Settings */}
      <div id="chat-settings" className="pane-scroll min-h-0 min-w-0 overflow-y-auto p-3.5 border-b space-y-2.5 select-text" data-testid="chat-settings" role="region" aria-label="Chế độ, kịch bản và cấu hình" tabIndex={0} style={{ borderColor: 'var(--border-glass)' }}>
        <div className="flex flex-wrap items-center justify-between gap-1">
          <div className="flex items-center gap-2">
            <TerminalIcon className="w-4 h-4 text-soc-accent" />
            <h1 className="font-bold text-xs tracking-wider uppercase font-mono text-soc-text">SOC THREAT HUNTING CHAT</h1>
          </div>
          <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-emerald-500/15 text-soc-success border border-emerald-500/35 flex items-center gap-1 font-semibold">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
            {experimental ? experimental.branch === 'rag' ? 'RAG' : 'GraphRAG' : 'GraphRAG'}
          </span>
        </div>
        {savedStudyViewer && <div className="flex flex-wrap items-center gap-2">
          <a href="/results" className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 text-[10px] font-semibold text-soc-accent hover:opacity-85 transition">
            Bảng tổng hợp 24 kết quả (/results)
          </a>
        </div>}
        {experimental?.configuration?.current_source_profile && !savedStudyViewer && <div className="flex flex-wrap items-center gap-2">
          <button type="button" disabled={isLoading}
            onClick={() => experimental.savedView ? experimental.onExitSavedView?.() : experimental.onSavedView?.()}
            aria-label="Xem bản MSHTA accepted đã lưu"
            className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-2 py-1 text-[10px] text-soc-accent font-medium hover:opacity-85 transition">
            {experimental.savedView ? 'Đang xem bản MSHTA đã lưu · 0 API calls (Nhấp để thoát)' : 'Xem bản MSHTA accepted đã lưu'}
          </button>
        </div>}
        <details open={!experimental?.savedView} data-testid="settings-fold">
        <summary className="cursor-pointer text-[10px] text-soc-muted font-medium">Cấu hình và metadata</summary>
        <div className="pt-2 space-y-2">
        {onModeChange && !sourceReview && <div className="flex gap-2">
          {experimental?.configuration?.legacy_available !== false && <label className="flex-1 min-w-0 text-[10px] text-soc-muted">Chế độ
            <select aria-label="Chế độ" value={mode} disabled={isLoading || experimental?.configuration?.runtime_mode === 'offline_source_review'}
              title={experimental?.configuration?.runtime_mode === 'offline_source_review' ? 'Workspace này chỉ hỗ trợ xem nguồn offline' : undefined}
              onChange={e => onModeChange(e.target.value as 'legacy' | 'experimental')}
              className="w-full soc-field border rounded-lg px-2 py-1.5 text-xs mt-0.5">
              <option value="experimental">Experimental</option><option value="legacy">Dashboard legacy</option>
            </select>
          </label>}
          {experimental && <label className="text-[10px] text-soc-muted">Nhánh
            <select aria-label="Nhánh" value={experimental.branch} disabled={isLoading}
              onChange={e => experimental.onBranchChange(e.target.value as ExperimentalBranch)}
              className="w-full soc-field border rounded-lg px-2 py-1.5 text-xs mt-0.5">
              <option value="rag">RAG</option><option value="graphrag">GraphRAG</option>
            </select>
          </label>}
        </div>}
        {sourceReview && experimental && <div className="flex items-center justify-between gap-2 text-[10px]">
          <span className="text-soc-muted">Khám phá nguồn</span>
          <div className="flex gap-1">{(['rag', 'graphrag'] as const).map(value => <button key={value} type="button" disabled={isLoading}
            aria-pressed={experimental.branch === value} onClick={() => experimental.onBranchChange(value)}
            className={`rounded-lg border px-3 py-1.5 font-medium transition ${experimental.branch === value ? 'bg-cyan-500/15 border-cyan-500/45 text-soc-accent' : 'soc-subtle text-soc-muted hover:text-soc-text'}`}>{value === 'rag' ? 'RAG' : 'GraphRAG'}</button>)}</div>
        </div>}
        {/* Scenario Selector */}
        <div>
          <label className="text-[10px] text-soc-muted block mb-1 font-mono uppercase tracking-wider">Kịch bản (Scenario):</label>
          <select
            aria-label="Kịch bản"
            disabled={isLoading}
            value={selectedScenario}
            onChange={(e) => onSelectScenario(e.target.value)}
            className="w-full soc-field border rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:border-cyan-500 font-medium"
          >
            {experimental ? Object.entries({
              'purplesharp-ad': '3.3.1 Kịch bản brute force và đăng nhập bất thường',
              'mshta-powershell': '3.3.2 Kịch bản thực thi PowerShell nghi vấn',
              'regsvr32-c2': '3.3.3 Kịch bản kết nối mạng bất thường hoặc nghi vấn C2'
            }).map(([id, name]) =>
              <option key={id} value={id}>{name}</option>) : scenarios.map((s) => (
              <option key={s.scenario_id} value={s.scenario_id}>
                {s.name} ({s.node_count} nodes, {s.chunk_count} chunks)
              </option>
            ))}
          </select>
        </div>

        {sourceReview && experimental ? <div className="space-y-2" data-testid="demo-controls">
          <div className="grid grid-cols-3 gap-1.5">{(experimental.configuration?.presets || []).map((preset, index) => <button key={preset.case_id} type="button"
            disabled={isLoading} onClick={() => experimental.onDemo?.(preset)} aria-label={`Demo ${preset.scenario_id}`}
            className={`rounded-xl border p-2 text-left transition ${preset.scenario_id === selectedScenario ? 'border-cyan-500/45 bg-cyan-500/10' : 'glass-card hover:border-cyan-500/40'}`}>
            <span className="block text-[9px] text-soc-muted">DEMO {String(index + 1).padStart(2, '0')}</span>
            <span className="block mt-1 text-[11px] text-soc-accent font-semibold">{preset.scenario_id === 'purplesharp-ad' ? 'Xác thực AD' : preset.scenario_id === 'mshta-powershell' ? 'MSHTA' : 'Regsvr32'}</span>
          </button>)}</div>
          <p className="text-[10px] text-soc-muted">Dữ liệu thật · phân tích offline · chưa gọi LLM</p>
          <ExperimentalDetails title="Thông tin nghiên cứu và cấu hình kỹ thuật" value={experimental.configuration} />
        </div> : experimental ? <div className="space-y-1.5 text-[10px]" data-testid="experimental-controls">
          {(experimental.configuration?.artifact_profiles?.length ?? 0) > 0 && <label className="block text-soc-muted">Cấu hình artifacts
            <select aria-label="Cấu hình artifacts" disabled={isLoading} value={experimental.configuration?.profile_id || ''}
              onChange={e => experimental.onProfileChange?.(e.target.value)} className="w-full soc-field border rounded p-1.5 mt-0.5 text-xs">
              {(experimental.configuration?.artifact_profiles || []).map((p: any, idx: number) => {
                const pid = p.id || p.profile_id || `profile-${idx}`;
                return <option key={pid} value={pid}>{p.label || pid}</option>;
              })}
            </select>
          </label>}
          <p className="text-soc-muted">{experimental.configuration?.mode === 'historical_replay_only' ? 'Checkpoint lịch sử · saved replay only' : 'Integrated research draft · human review pending'}</p>
          {(experimental.configuration?.current_source_profile || savedStudyViewer) && <p className="text-soc-accent font-medium" data-testid="current-live-model">
            LLM: {experimental.configuration?.model?.model_name || 'chưa cấu hình'} · E5 + CTI · RAG / GraphRAG
          </p>}
          {experimental.configuration?.release_limitation && <p role="status" className="text-soc-muted leading-relaxed">{experimental.configuration.release_limitation}</p>}
          <p className="text-soc-accent font-medium" data-testid="execution-mode">{!experimental.configuration
            ? 'Offline · 0 request LLM'
            : experimental.configuration.mode === 'experimental_live_demo'
            ? experimental.liveEnabled ? 'LIVE đã bật rõ ràng' : 'Live chưa bật tại dashboard — chưa gửi hunt'
            : 'Offline · 0 request LLM'}</p>
          <label className="flex items-center gap-2 text-soc-text">
            <input aria-label="Bật Live" type="checkbox" checked={experimental.liveEnabled}
              disabled={isLoading || experimental.savedView || experimental.configuration?.mode !== 'experimental_live_demo'}
              onChange={e => experimental.onLiveChange(e.target.checked)} />
            Bật Live (cần service khởi động --live với request cap)
          </label>
          <p className="text-soc-muted">Requests session: {experimental.configuration?.llm_http_attempts ?? 0}/{experimental.configuration?.maximum_llm_requests ?? 0} · không tự retry/fallback</p>
          {experimental.configuration?.stopped_reason && <p role="alert" className="text-soc-warning font-medium">Session đã dừng: {experimental.configuration.stopped_reason}</p>}
          <ExperimentalDetails title="Cấu hình kỹ thuật" value={experimental.configuration} />
        </div> : <details className="text-[10px]">
        <summary className="cursor-pointer text-soc-muted">Cấu hình kỹ thuật</summary>
        <div className="flex items-center justify-between text-xs pt-2">
          <label className="flex items-center gap-1.5 cursor-pointer text-soc-muted hover:text-soc-text">
            <input
              type="checkbox"
              disabled={isLoading}
              checked={enforceGate}
              onChange={(e) => setEnforceGate(e.target.checked)}
              className="rounded soc-field text-cyan-500 focus:ring-0"
            />
            <span className="text-[11px] font-mono">Two-Stage Gate</span>
          </label>

          <label className="flex items-center gap-1.5 cursor-pointer text-soc-muted hover:text-soc-text">
            <input
              type="checkbox"
              disabled={isLoading}
              checked={useLLM}
              onChange={(e) => setUseLLM(e.target.checked)}
              className="rounded soc-field text-cyan-500 focus:ring-0"
            />
            <span className="text-[11px] font-mono flex items-center gap-1">
              <SparklesIcon className="w-3 h-3 text-soc-accent" /> Grounded LLM
            </span>
          </label>
        </div>
        </details>}
        </div>
        </details>
      </div>

      <PaneDivider orientation="horizontal" label="Đổi chiều cao cấu hình và câu trả lời" controls="chat-settings chat-feed"
        value={settingsHeight} min={MIN_SETTINGS_HEIGHT} max={available - MIN_ANSWER_HEIGHT}
        onDelta={delta => changeRatio(clamp(settingsHeight + delta, MIN_SETTINGS_HEIGHT, available - MIN_ANSWER_HEIGHT) / available)}
        onReset={() => changeRatio(DEFAULT_SETTINGS_RATIO)} />

      {/* Messages Feed */}
      <div id="chat-feed" className="pane-scroll min-h-0 min-w-0 overflow-y-auto p-3.5 space-y-3.5 text-xs select-text" data-testid="chat-feed" role="region" aria-label="Câu hỏi, câu trả lời và citations" tabIndex={0}>
        {experimental && <>
          {experimental.error && <p role="alert" className="text-soc-danger break-words font-medium">{experimental.error}</p>}
          {experimental.response ? <ExperimentalResult response={experimental.response} /> : !isLoading &&
            <p className="text-soc-muted">Nhập câu hỏi tự do. Presets chỉ là gợi ý; bản nháp vẫn cần human review.</p>}
        </>}
        {!experimental && messages.map((m) => (
          <div
            key={m.id}
            className={`flex flex-col ${m.sender === 'user' ? 'items-end' : 'items-start'}`}
          >
            <div className="text-[10px] font-mono text-soc-muted mb-1 flex items-center gap-1">
              <span>{m.sender === 'user' ? 'Analyst' : 'Threat Hunter Co-Pilot'}</span>
              <span>•</span>
              <span>{m.timestamp}</span>
            </div>

            <div
              className={`max-w-[92%] rounded-xl p-3 border leading-relaxed ${
                m.sender === 'user'
                  ? 'bg-cyan-500/15 border-cyan-500/40 text-soc-text shadow-sm'
                  : m.isError
                  ? 'bg-rose-500/10 border-rose-500/40 text-soc-danger shadow-sm'
                  : 'glass-card text-soc-text shadow-sm'
              }`}
              style={{ borderColor: m.sender === 'user' || m.isError ? undefined : 'var(--border-glass)' }}
            >
              <div>{m.text}</div>
              {m.response?.replay && (
                <div className="mt-2 text-[10px] text-soc-warning break-all">REPLAY/MOCK · {m.response.replay.mode} · {m.response.replay.source_file} · Không gọi API LLM.</div>
              )}

              {/* Forensic Report Card */}
              {m.response && m.response.status !== 'abstained' && (
                <div className="mt-3 pt-2.5 border-t space-y-2.5" style={{ borderColor: 'var(--border-glass)' }}>
                  {/* Gate Badge */}
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="flex items-center gap-1 text-soc-success font-mono font-medium">
                      <CheckCircleIcon className="w-3.5 h-3.5" /> Gate: {m.response.execution?.gate_enforced === false ? 'DISABLED' : m.response.gate_decision?.decision === 'proceed' ? 'PROCEED' : 'CHƯA ĐÁNH GIÁ'}
                    </span>
                    {m.response.subgraph && (
                      <span className="text-[10px] font-mono text-soc-muted">
                        Subgraph: {m.response.subgraph.node_count} nodes
                      </span>
                    )}
                  </div>

                  {m.response.provider_error && (
                    <div className="p-2 rounded border border-rose-500/40 bg-rose-500/10 text-soc-danger text-[11px]">
                      Provider: {m.response.provider_error.kind} (HTTP {m.response.provider_error.http_status ?? 'unknown'}) · {m.response.execution?.fallback_used ? 'Offline Fallback' : 'Chưa có câu trả lời LLM'} · Không phải kết luận thiếu bằng chứng.
                      {m.response.provider_error.retry_after_seconds != null && <div>Retry-After: {m.response.provider_error.retry_after_seconds}s · Không tự retry tại giao diện.</div>}
                    </div>
                  )}
                  {m.response.validation && (
                    <div className="p-2 rounded border border-amber-500/35 bg-amber-500/10 text-soc-warning text-[11px]">
                      Validation: {m.response.validation.status}. Phạm vi: {m.response.validation.scope}. Narrative và verdict là bản nháp chưa được người dùng duyệt.
                    </div>
                  )}
                  {/* LLM or explicitly identified offline draft */}
                  {isRejected(m.response) ? (
                    <div role="alert" className="p-2 rounded border border-rose-500/40 bg-rose-500/10 text-soc-danger text-[11px] space-y-1">
                      <div>Output bị từ chối. Chưa có câu trả lời được chấp nhận cho request này.</div>
                      {m.response.validation?.issues?.map((issue, index) => (
                        <div key={index}>{issue.code}: {issue.reason || 'Xem diagnostic JSON để biết chi tiết.'}</div>
                      ))}
                      <button type="button" onClick={() => downloadJsonReport(m.response!)} className="text-soc-accent underline">
                        Tải diagnostic JSON (rejected output)
                      </button>
                    </div>
                  ) : m.response.report ? (
                    <div className="soc-subtle border rounded-lg p-2.5 space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold tracking-wider uppercase border ${
                            m.response.report.verdict === 'MALICIOUS'
                              ? 'bg-rose-500/15 text-soc-danger border-rose-500/40'
                              : m.response.report.verdict === 'SUSPICIOUS'
                              ? 'bg-amber-500/15 text-soc-warning border-amber-500/40'
                              : m.response.report.verdict === 'BENIGN'
                              ? 'bg-emerald-500/15 text-soc-success border-emerald-500/40'
                              : 'soc-subtle text-soc-muted'
                          }`}
                        >
                          {m.response.report.verdict ?? 'CHƯA ĐÁNH GIÁ'}
                        </span>

                        <div className="flex gap-2">
                          {canExportAcceptedDraft(m.response) && <button
                            type="button"
                            onClick={() => downloadMarkdownReport(m.response!)}
                            className="text-soc-accent hover:opacity-80 flex items-center gap-1 text-[10px] font-mono transition"
                            title="Tải báo cáo điều tra Markdown"
                          >
                            <DownloadIcon className="w-3 h-3" /> Xuất MD (draft)
                          </button>}
                          <button
                            type="button"
                            onClick={() => downloadJsonReport(m.response!)}
                            className="text-soc-muted hover:text-soc-text flex items-center gap-1 text-[10px] font-mono transition"
                            title="Tải dữ liệu JSON"
                          >
                            <DownloadIcon className="w-3 h-3" /> {canExportAcceptedDraft(m.response) ? 'JSON (draft)' : 'Diagnostic JSON'}
                          </button>
                        </div>
                      </div>

                      {/* Direct Short Answer + Summary */}
                      {m.response.report.direct_answer && (
                        <div className="bg-cyan-500/10 border border-cyan-500/30 rounded-lg p-2 text-[11px] leading-relaxed">
                          <div className="flex items-center gap-1.5 font-semibold text-soc-accent text-[10px] font-mono mb-1">
                            <SparklesIcon className="w-3.5 h-3.5" /> Bản nháp từ nguồn ({m.response.report.ai_engine || 'chưa xác định'}):
                          </div>
                          <div className="font-medium text-soc-text whitespace-pre-wrap">{m.response.report.direct_answer}</div>
                        </div>
                      )}
                      {m.response.report.executive_summary && (
                        <div className="text-[11px] text-soc-text leading-normal whitespace-pre-wrap">
                          {m.response.report.executive_summary}
                        </div>
                      )}

                      {/* Toggle Details Button */}
                      <div className="pt-1 flex justify-end">
                        <button
                          type="button"
                          onClick={() => setShowDetailsMap(prev => ({ ...prev, [m.id]: !prev[m.id] }))}
                          className="text-[10px] font-mono text-soc-accent hover:underline flex items-center gap-1"
                        >
                          {showDetailsMap[m.id] ? '▲ Thu gọn chi tiết kỹ thuật' : '▼ Xem chi tiết phân tích, chuỗi tấn công & MITRE'}
                        </button>
                      </div>

                      {/* Collapsible Details */}
                      {showDetailsMap[m.id] && (
                        <div className="pt-2 border-t space-y-2" style={{ borderColor: 'var(--border-glass)' }}>
                          {m.response.report.technical_analysis && (
                            <div className="text-[11px] text-soc-text whitespace-pre-wrap leading-relaxed">
                              {m.response.report.technical_analysis}
                            </div>
                          )}
                          {m.response.report.evidence_refs?.map((reference) => (
                            <div key={reference} className="text-[10px] text-soc-accent font-mono break-all">Citation: {reference}</div>
                          ))}
                          {m.response.validation?.reference_checks?.map((check) => (
                            <div key={check.reference} className="text-[10px] text-soc-warning font-mono break-all">
                              Reference: {check.reference} · {check.status}
                            </div>
                          ))}
                          {/* Attack Chain */}
                          {(m.response.report.attack_chain?.length ?? 0) > 0 && (
                            <div className="space-y-1.5">
                              <span className="text-[10px] text-soc-muted uppercase font-mono font-semibold block">
                                Chuỗi Tấn Công (Attack Chain):
                              </span>
                              {m.response.report.attack_chain?.map((step) => (
                                <div
                                  key={step.step_number}
                                  className="text-[10px] font-mono soc-subtle p-2 rounded-md flex flex-col gap-0.5 border"
                                >
                                  <div className="text-soc-accent font-semibold">
                                    #{step.step_number}. {step.source_entity} ➔ {step.target_entity}
                                  </div>
                                  <div className="text-soc-muted">Action: {step.action}</div>
                                  <div className="text-[9px] text-soc-success">Ref: {step.evidence_ref}</div>
                                </div>
                              ))}
                            </div>
                          )}

                          {/* MITRE Mapping */}
                          {(m.response.report.mitre_mappings?.length ?? 0) > 0 && (
                            <div className="flex flex-wrap gap-1 pt-1">
                              {m.response.report.mitre_mappings?.map((mitre) => (
                                <span
                                  key={mitre.technique_id}
                                  className="px-1.5 py-0.5 rounded text-[10px] bg-rose-500/15 text-soc-danger border border-rose-500/35 font-mono"
                                  title={mitre.rationale}
                                >
                                  {mitre.technique_id} ({mitre.technique_name}) · {mitre.evidence_support || mitre.confidence} · {mitre.assessment_status || 'chưa duyệt'}
                                </span>
                              ))}
                            </div>
                          )}

                          {/* Sigma Matches */}
                          {(m.response.report.sigma_matches?.length ?? 0) > 0 && (
                            <div className="space-y-1">
                              <span className="text-[10px] text-soc-muted uppercase font-mono font-semibold block">Sigma Rules:</span>
                              {m.response.report.sigma_matches.map((rule, idx) => (
                                <div key={idx} className="text-[10px] font-mono text-soc-text break-all">• {rule}</div>
                              ))}
                            </div>
                          )}

                          {/* Containment Recommendations */}
                          {(m.response.report.containment_recommendations?.length ?? 0) > 0 && (
                            <div className="space-y-1">
                              <span className="text-[10px] text-soc-muted uppercase font-mono font-semibold block">Khuyến nghị điều tra / xử lý tiếp:</span>
                              <ul className="list-disc list-inside text-[10px] text-soc-text">
                                {m.response.report.containment_recommendations.map((rec, idx) => (
                                  <li key={idx}>{rec}</li>
                                ))}
                              </ul>
                            </div>
                          )}

                          {/* Unverified Claims */}
                          {(m.response.report.unverified_claims?.length ?? 0) > 0 && (
                            <div className="p-2 rounded bg-amber-500/10 border border-amber-500/35 text-[10px] text-soc-warning space-y-0.5">
                              <span className="font-semibold flex items-center gap-1 font-mono">
                                <AlertTriangleIcon className="w-3 h-3" /> Giới hạn bằng chứng (Unverified):
                              </span>
                              <ul className="list-disc list-inside text-soc-muted">
                                {m.response.report.unverified_claims?.map((claim, idx) => (
                                  <li key={idx}>{claim}</li>
                                ))}
                              </ul>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  ) : (
                    /* Fallback to raw retrieval hits */
                    <div className="space-y-1.5">
                      <span className="text-[10px] text-soc-muted font-mono block">Các đoạn tri thức truy xuất:</span>
                      {(m.response.retrieval_hits || []).slice(0, 3).map((h, i) => (
                        <div key={i} className="p-2 soc-subtle rounded-md text-[10px] text-soc-text font-mono border">
                          <span className="text-soc-accent font-semibold">[{h.chunk_type}]</span> {h.content?.slice(0, 160)}...
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Gate Rejection Alert */}
              {m.response && m.response.status === 'abstained' && (
                <div className="mt-2.5 p-2.5 bg-rose-500/10 border border-rose-500/35 rounded-lg text-soc-danger text-[11px] flex items-start gap-2">
                  <ShieldIcon className="w-4 h-4 shrink-0 mt-0.5" />
                  <div>
                    <div className="font-semibold font-mono">Truy vấn bị từ chối bởi gate ({m.response.gate_decision?.abstention_stage || 'chưa rõ'})</div>
                    <div className="text-[10px] text-soc-muted mt-0.5">
                      {m.response.reason || 'Câu hỏi thiếu bằng chứng log hoặc nằm ngoài phạm vi.'}
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        ))}
        {isLoading && (
          <div role="status" className="flex items-center gap-2 text-soc-muted text-xs p-2 font-mono">
            <span className="animate-spin text-soc-accent">⏳</span>
            <span>Đang truy xuất đồ thị và phân tích bằng chứng...</span>
          </div>
        )}
      </div>

      </div>
      {/* Quick Prompts (Collapsible with Toggle button) */}
      {experimental?.savedView ? null : sourceReview ? <div className="shrink-0 border-t px-3.5 py-2 text-[10px] text-soc-muted" style={{ borderColor: 'var(--border-glass)' }}>Chọn Demo để trình diễn ngay, hoặc đặt câu hỏi có tên tiến trình / PurpleSharp.</div> : <div className="chat-suggestions pane-scroll min-h-0 min-w-0 overflow-y-auto border-t soc-subtle">
        <div className="px-3.5 py-1.5 flex items-center justify-between">
          <span className="text-[10px] text-soc-muted font-mono uppercase tracking-wider font-semibold">Gợi ý truy vấn nhanh</span>
          <button
            type="button"
            onClick={() => setShowSuggestions((prev) => !prev)}
            className="text-[10px] font-mono px-2 py-0.5 rounded soc-field text-soc-accent border transition flex items-center gap-1 hover:opacity-85"
          >
            {showSuggestions ? '▲ Ẩn gợi ý' : '▼ Hiện gợi ý'}
          </button>
        </div>

        {showSuggestions && (
          <div className="px-3.5 pb-2.5 flex flex-wrap gap-1">
            {experimental ? (experimental.configuration?.presets || []).map(preset => <button key={preset.case_id}
              type="button" disabled={isLoading} onClick={() => experimental.onPreset(preset)}
              className="text-[10px] soc-field px-2 py-1 rounded-md border text-left break-words hover:border-cyan-500/40 transition">
              Gợi ý {preset.case_id}: {preset.query}
            </button>) : (quickQueries[selectedScenario] || []).map((q, idx) => (
              <button
                key={idx}
                type="button"
                disabled={isLoading}
                onClick={() => handleSend(q)}
                className="text-[10px] soc-field hover:border-cyan-500/40 px-2 py-1 rounded-md transition border font-mono truncate max-w-full text-left disabled:opacity-50"
              >
                {q}
              </button>
            ))}
          </div>
        )}
      </div>}

      {/* Input Area */}
      <div hidden={experimental?.savedView} className="shrink-0 min-w-0 p-3 border-t soc-subtle" data-testid="chat-composer">
        {experimental && experimental.configuration?.saved_replay_available !== false && experimental.configuration?.presets.filter(preset => preset.query === experimental.query.trim() && preset.scenario_id === selectedScenario).map(preset =>
          <button type="button" key={preset.case_id} disabled={isLoading} onClick={() => experimental.onReplay(preset)}
            className="text-[10px] text-soc-warning underline mb-2 font-medium block">Xem bản lưu {preset.case_id} · replay · 0 LLM mới</button>)}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleSend();
          }}
          className="flex min-w-0 gap-2"
        >
          <input
            aria-label="Câu hỏi"
            type="text"
            value={experimental ? experimental.query : query}
            disabled={isLoading}
            maxLength={experimental ? 12000 : undefined}
            onChange={(e) => experimental ? experimental.onQueryChange(e.target.value) : setQuery(e.target.value)}
            placeholder="Nhập câu hỏi điều tra an toàn thông tin..."
            className="flex-1 min-w-0 soc-field border rounded-xl px-3 py-2 text-xs placeholder-gray-500 focus:outline-none focus:border-cyan-500 font-medium"
          />
          <button
            type="submit"
            disabled={isLoading || !(experimental ? experimental.query : query).trim() || !!experimental && (!experimental.configuration || (experimental.configuration.generation_disabled && experimental.configuration.runtime_mode !== 'offline_source_review'))}
            className="shrink-0 whitespace-nowrap bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold px-3.5 py-2 rounded-xl text-xs flex items-center gap-1.5 transition font-mono shadow-sm"
          >
            <SendIcon className="w-3.5 h-3.5" />
            <span>{experimental ? experimental.liveEnabled ? 'Gửi Live' : 'Gửi offline' : 'Gửi'}</span>
          </button>
        </form>
      </div>
    </div>
  );
};
