import { ExperimentalBranch, ExperimentalPreset } from '../experimentalDashboard';
import { ExperimentalResponse } from '../experimentalState';

interface Props {
  questionId: string | null;
  question: string;
  branch: ExperimentalBranch;
  presets: ExperimentalPreset[];
  response: ExperimentalResponse | null;
  isLoading: boolean;
  onSelect: (questionId: string, branch: ExperimentalBranch) => void;
}

export function SavedBenchmarkAnswer({ questionId, question, branch, presets, response, isLoading, onSelect }: Props) {
  const item = response?.benchmark_v15;
  const raw = response?.actual_answer;
  const direct = response?.report?.direct_answer;
  const label = (value: ExperimentalBranch) => value === 'rag' ? 'RAG' : 'GraphRAG';
  return <div className="glass-panel h-full min-h-0 flex flex-col border-l text-soc-text">
    <header className="shrink-0 px-4 py-3 space-y-3 glass-card border-b">
      <a href="/results" className="text-xs text-soc-accent underline underline-offset-4">← Danh mục 210 câu</a>
      <div className="flex flex-wrap items-center gap-2">
        {(['rag', 'graphrag'] as const).map(value => <button key={value} type="button"
          aria-pressed={branch === value} disabled={!questionId || isLoading}
          onClick={() => { if (questionId && value !== branch) onSelect(questionId, value); }}
          className={`rounded-lg border px-3 py-1.5 text-xs font-medium disabled:opacity-50 ${branch === value
            ? 'border-cyan-500/60 bg-cyan-500/15 text-soc-accent' : 'soc-subtle text-soc-muted'}`}>
          {label(value)}
        </button>)}
      </div>
      <label className="block text-xs text-soc-muted">Đổi câu hỏi
        <select value={questionId || ''} disabled={isLoading} onChange={e => onSelect(e.target.value, branch)}
          className="block w-full min-w-0 mt-1 px-2 py-1.5 soc-field border rounded-lg text-xs">
          {!questionId && <option value="" disabled>Chọn mã câu</option>}
          {['PS', 'AUTH', 'NET'].map(prefix => <optgroup key={prefix} label={prefix}>
            {presets.filter(p => p.case_id.startsWith(prefix + '-')).map(p =>
              <option value={p.case_id} key={p.case_id}>{p.case_id} · {p.query}</option>)}
          </optgroup>)}
        </select>
      </label>
    </header>
    <div className="pane-scroll flex-1 min-h-0 p-4 overflow-y-auto select-text space-y-3" aria-busy={isLoading}
      data-testid="benchmark-answer-pane" data-question-id={questionId || ''} data-branch={branch}>
      <p className="text-[11px] text-soc-accent font-mono">{questionId} · {label(branch)}
        {item?.question_type && <span className="text-soc-muted"> · {item.question_type}</span>}</p>
      <h1 className="text-sm font-semibold leading-relaxed break-words">{question}</h1>
      {isLoading ? <p role="status" className="text-xs text-soc-muted">Đang đọc lượt đã lưu…</p>
        : item?.stopped_before_llm ? <p className="glass-card border rounded-lg p-3 text-sm text-soc-warning"
          data-testid="benchmark-no-response">Vượt giới hạn ngữ cảnh – không có phản hồi LLM</p>
        : typeof raw === 'string' ? <>
          {item?.validator_status === 'validation_failed' && <p className="text-xs text-soc-warning"
            data-testid="benchmark-validator-failed">Trượt validator · phản hồi gốc đã lưu</p>}
          <div className="glass-card border rounded-xl p-3 space-y-2">
            <h2 className="text-xs font-semibold text-soc-accent">Trả lời trực tiếp</h2>
            <p className="whitespace-pre-wrap break-words text-sm leading-relaxed" data-testid="benchmark-direct-answer">
              {typeof direct === 'string' && direct.trim() ? direct : 'Phản hồi đã lưu không tách phần trả lời trực tiếp.'}
            </p>
          </div>
          <details className="glass-card border rounded-xl p-3" key={`${questionId}/${branch}`}>
            <summary className="cursor-pointer text-xs font-semibold">Câu trả lời đầy đủ</summary>
            <pre className="mt-3 text-xs leading-relaxed whitespace-pre-wrap break-words" data-testid="benchmark-raw-answer">{raw}</pre>
          </details>
        </> : <p className="text-xs text-soc-muted">Chưa đọc được phản hồi của lượt này.</p>}
    </div>
  </div>;
}
