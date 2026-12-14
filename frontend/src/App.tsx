import React, { useState, useEffect, useMemo, useRef } from 'react';
import { CytoscapeGraph } from './components/CytoscapeGraph';
import { ChatPanel } from './components/ChatPanel';
import { EvidenceSidebar } from './components/EvidenceSidebar';
import { SavedBenchmarkAnswer } from './components/SavedBenchmarkAnswer';
import { PaneDivider } from './components/PaneDivider';
import { COLUMN_MINIMUMS, DEFAULT_COLUMNS, DEFAULT_SETTINGS_RATIO, DIVIDER_SIZE, MIN_LAYOUT_WIDTH, columnPixels, resizeColumns } from './splitLayout';
import { usePaneSize } from './usePaneSize';
import { CyberGraphShieldIcon, SunIcon, MoonIcon, RefreshIcon } from './components/SvgIcons';
import { CytoscapeElement, EvidenceItem, HuntResponse, ScenarioInfo } from './types';
import { ExperimentalResponse } from './experimentalState';
import { loadSavedLiveResult } from './savedLiveResult';
import {
  assertCurrentRequest,
  experimentalApi,
  ExperimentalBranch,
  ExperimentalConfiguration,
  ExperimentalPreset,
  experimentalGraph,
  formatFailureDetail,
  getArtifactProfile,
  initialOfflineDemo,
  runExperimental,
  selectArtifactProfile,
} from './experimentalDashboard';

function readInitialUrlParams(): { savedMshta: boolean; savedCaseId: string | null; savedBranch: ExperimentalBranch | null } {
  if (typeof window === 'undefined' || !window.location?.search) {
    return { savedMshta: false, savedCaseId: null, savedBranch: null };
  }
  const params = new URLSearchParams(window.location.search);
  const view = params.get('view');
  const savedCaseId = params.get('saved')?.trim() || null;
  const rawBranch = params.get('branch')?.trim() || null;
  const savedBranch: ExperimentalBranch | null = rawBranch === 'rag' || rawBranch === 'graphrag' ? rawBranch : null;
  return { savedMshta: view === 'saved-mshta', savedCaseId, savedBranch };
}

function cleanErrorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export const App: React.FC = () => {
  const initialParams = useMemo(() => readInitialUrlParams(), []);
  const [savedView, setSavedView] = useState(initialParams.savedMshta);
  const [columns, setColumns] = useState(DEFAULT_COLUMNS);
  const [settingsRatio, setSettingsRatio] = useState(DEFAULT_SETTINGS_RATIO);
  const [mobilePane, setMobilePane] = useState<'evidence' | 'graph' | 'chat'>('chat');
  const [isNarrowViewport, setIsNarrowViewport] = useState(false);
  const splitRef = useRef<HTMLElement>(null);
  const splitWidth = usePaneSize(splitRef, 'width', 1200);
  const widths = columnPixels(columns, splitWidth - 2 * DIVIDER_SIZE);
  const resetLayout = () => { setColumns(DEFAULT_COLUMNS); setSettingsRatio(DEFAULT_SETTINGS_RATIO); };
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    return (localStorage.getItem('soc_theme') as 'dark' | 'light') || 'dark';
  });

  const [scenarios, setScenarios] = useState<ScenarioInfo[]>([]);
  const [selectedScenario, setSelectedScenario] = useState<string>('mshta-powershell');
  const [graphElements, setGraphElements] = useState<CytoscapeElement[]>([]);
  const [evidenceItems, setEvidenceItems] = useState<EvidenceItem[]>([]);
  const [selectedNode, setSelectedNode] = useState<any | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [mode, setMode] = useState<'legacy' | 'experimental'>('experimental');
  const [branch, setBranch] = useState<ExperimentalBranch>(initialParams.savedBranch || 'rag');
  const [configuration, setConfiguration] = useState<ExperimentalConfiguration | null>(null);
  const [experimentalResponse, setExperimentalResponse] = useState<ExperimentalResponse | null>(null);
  const [experimentalQuery, setExperimentalQuery] = useState('');
  const [savedQuestionId, setSavedQuestionId] = useState<string | null>(initialParams.savedCaseId);
  const [liveEnabled, setLiveEnabled] = useState(false);
  const epoch = useRef(0);
  const inFlight = useRef(false);
  const abortRef = useRef<AbortController | null>(null);
  const autoDemoStarted = useRef(false);

  const sourceReviewMode = mode === 'experimental' && configuration?.runtime_mode === 'offline_source_review' &&
    configuration.mode === 'experimental_offline_demo' && configuration.generation_disabled === true && configuration.maximum_llm_requests === 0;
  const savedStudyViewer = mode === 'experimental' && configuration?.saved_study_viewer === true;
  const benchmarkViewer = savedStudyViewer && configuration?.benchmark_v15_viewer === true;
  const displayedGraph = useMemo(() => mode === 'experimental' ? experimentalGraph(experimentalResponse) : graphElements,
    [mode, experimentalResponse, graphElements]);

  const cancelPendingAbort = () => {
    abortRef.current?.abort();
    abortRef.current = null;
  };

  const exitSavedView = () => {
    setSavedView(false);
    setSettingsRatio(DEFAULT_SETTINGS_RATIO);
    if (typeof window !== 'undefined' && window.history?.replaceState) {
      window.history.replaceState(null, '', window.location?.pathname || '/');
    }
  };

  const clearResult = (opts?: { keepLegacyEvidence?: boolean; keepSavedView?: boolean }) => {
    cancelPendingAbort();
    epoch.current += 1;
    inFlight.current = false;
    setIsLoading(false);
    if (!opts?.keepSavedView && savedView) {
      exitSavedView();
    }
    setExperimentalResponse(null);
    if (!opts?.keepLegacyEvidence) {
      setGraphElements([]);
      setEvidenceItems([]);
    }
    setSelectedNode(null);
    setErrorMessage(null);
  };

  const loadSavedStudyCase = async (caseId: string, targetBranch: ExperimentalBranch, presets = configuration?.presets) => {
    if (inFlight.current) return;
    cancelPendingAbort();
    inFlight.current = true;
    const token = ++epoch.current;
    const controller = new AbortController();
    abortRef.current = controller;
    setIsLoading(true);
    setSelectedNode(null);
    setErrorMessage(null);
    setExperimentalResponse(null);
    setGraphElements([]);
    setEvidenceItems([]);
    setSavedQuestionId(caseId);
    const matchedPreset = (presets || []).find(p => p.case_id === caseId);
    if (matchedPreset) {
      setSelectedScenario(matchedPreset.scenario_id);
      setExperimentalQuery(matchedPreset.query);
    }
    setBranch(targetBranch);
    try {
      const response = await experimentalApi<ExperimentalResponse>(
        `saved?case_id=${encodeURIComponent(caseId)}&branch=${encodeURIComponent(targetBranch)}`,
        { signal: controller.signal, cache: 'no-store' },
      );
      if (token !== epoch.current) return;
      if (response.configuration?.benchmark_v15_viewer === true || response.benchmark_v15) {
        if (!matchedPreset || response.benchmark_v15?.question_id !== caseId || response.benchmark_v15.branch !== targetBranch) {
          throw new Error('Lượt đã lưu không khớp mã câu hoặc nhánh đã chọn.');
        }
        assertCurrentRequest(response, { query: matchedPreset.query, scenario_id: matchedPreset.scenario_id, branch: targetBranch });
      }
      setSelectedScenario(response.request.scenario_id);
      setBranch(response.request.branch as ExperimentalBranch);
      setExperimentalQuery(response.request.query);
      setExperimentalResponse({ ...response, display_origin: 'saved' });
      setConfiguration(previous => previous ? { ...previous, ...response.configuration } : previous);
      if (typeof window !== 'undefined' && window.history?.replaceState) {
        window.history.replaceState(null, '', `/?saved=${encodeURIComponent(caseId)}&branch=${encodeURIComponent(targetBranch)}`);
      }
    } catch (err) {
      if (controller.signal.aborted) return;
      if (token === epoch.current) setErrorMessage(cleanErrorText(err));
    } finally {
      if (token === epoch.current) {
        inFlight.current = false;
        setIsLoading(false);
        abortRef.current = null;
      }
    }
  };

  const selectScenario = (value: string) => {
    const preset = sourceReviewMode ? configuration?.presets.find(p => p.scenario_id === value) : null;
    if (preset) { void loadDemo(preset); return; }
    if (savedStudyViewer) {
      const studyPreset = configuration?.presets.find(p => p.scenario_id === value);
      if (studyPreset) { void loadSavedStudyCase(studyPreset.case_id, branch); return; }
    }
    clearResult();
    setSelectedScenario(value);
  };

  const selectMode = (value: 'legacy' | 'experimental') => {
    clearResult();
    setLiveEnabled(false);
    setMode(value);
  };

  // Sync theme attribute + optional classList
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    document.documentElement.classList?.toggle('dark', theme === 'dark');
    localStorage.setItem('soc_theme', theme);
  }, [theme]);

  const toggleTheme = () => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  };

  // Track narrow viewports (< 900px) in real browsers only
  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.addEventListener !== 'function') return;
    const update = () => {
      if (typeof window.innerWidth === 'number') {
        setIsNarrowViewport(window.innerWidth < 900);
      }
    };
    update();
    window.addEventListener('resize', update);
    return () => window.removeEventListener('resize', update);
  }, []);

  const showSavedResult = async (config = configuration) => {
    if (!config || inFlight.current) return;
    cancelPendingAbort();
    inFlight.current = true;
    const token = ++epoch.current;
    const controller = new AbortController();
    abortRef.current = controller;
    setIsLoading(true);
    setLiveEnabled(false);
    setSelectedNode(null);
    setErrorMessage(null);
    try {
      const response = await loadSavedLiveResult(config, controller.signal);
      if (token !== epoch.current || !response) return;
      setSavedView(true);
      setSelectedScenario(response.request.scenario_id);
      setBranch(response.request.branch as ExperimentalBranch);
      setExperimentalQuery(response.request.query);
      setExperimentalResponse({ ...response, display_compact: true });
      setSettingsRatio(0.14);
      setColumns([0.25, 0.27, 0.48]);
      if (typeof window !== 'undefined' && window.history?.replaceState) {
        window.history.replaceState(null, '', '?view=saved-mshta');
      }
    } catch (err) {
      if (controller.signal.aborted) return;
      if (token === epoch.current) setErrorMessage(cleanErrorText(err));
    } finally {
      if (token === epoch.current) {
        inFlight.current = false;
        setIsLoading(false);
        abortRef.current = null;
      }
    }
  };

  // Isolate both modes: experimental never loads whole-scenario production evidence/graphs.
  useEffect(() => {
    let active = true;
    const bootToken = epoch.current;
    if (mode === 'experimental') {
      experimentalApi<ExperimentalConfiguration>('config')
        .then(data => {
          if (!active || bootToken !== epoch.current) return;
          setConfiguration(data);
          if (data.benchmark_v15_viewer) {
            if (!initialParams.savedCaseId || !initialParams.savedBranch ||
                !data.presets.some(p => p.case_id === initialParams.savedCaseId)) {
              window.location.replace('/results');
              return;
            }
            void loadSavedStudyCase(initialParams.savedCaseId, initialParams.savedBranch, data.presets);
            return;
          }
          // 1. Explicit ?view=saved-mshta on live profile
          if (savedView) {
            if (data.current_source_profile && !data.saved_study_viewer) {
              void showSavedResult(data);
              return;
            }
            exitSavedView();
          }
          // 2. Explicit ?saved=<case_id>&branch=<branch> URL parameters
          if (initialParams.savedCaseId && data.saved_replay_available !== false) {
            const targetBranch = initialParams.savedBranch || 'graphrag';
            void loadSavedStudyCase(initialParams.savedCaseId, targetBranch, data.presets);
            return;
          }
          // 3. Current live profile: load recent / saved via GET only
          if ((data.current_source_profile || data.saved_study_viewer) && data.load_latest_on_open) {
            const token = epoch.current;
            if (!data.saved_study_viewer) {
              const first = data.presets.find(p => p.scenario_id === 'mshta-powershell');
              if (first) { setExperimentalQuery(first.query); setSelectedScenario(first.scenario_id); }
            }
            void experimentalApi<ExperimentalResponse | null>('recent').then(async current => {
              const response = current
                ? { ...current, display_origin: (data.saved_study_viewer ? 'saved' : 'current_session') as 'saved' | 'current_session' }
                : await loadSavedLiveResult(data);
              if (!active || token !== epoch.current || !response) return;
              setSelectedScenario(response.request.scenario_id);
              setBranch(response.request.branch as ExperimentalBranch);
              setExperimentalQuery(response.request.query);
              setExperimentalResponse(response);
              if (current) setConfiguration(previous => previous ? { ...previous, ...response.configuration } : previous);
            }).catch(err => { if (active && token === epoch.current) setErrorMessage(cleanErrorText(err)); });
            return;
          }
          // 4. Cap-0 offline source review auto-demo
          const preset = initialOfflineDemo(data);
          if (preset && !autoDemoStarted.current && epoch.current === 0) {
            autoDemoStarted.current = true;
            setSettingsRatio(0.34);
            void loadDemo(preset, data);
          }
        })
        .catch(err => { if (active && bootToken === epoch.current) setErrorMessage(cleanErrorText(err)); });
      return () => { active = false; };
    }
    fetch('/api/scenarios')
      .then(async (res) => {
        if (!res.ok) {
          const body = await res.json().catch(() => null);
          throw new Error(`HTTP ${res.status}${formatFailureDetail(body)}`);
        }
        return res.json();
      })
      .then((data) => {
        if (active && Array.isArray(data) && data.length > 0) {
          setScenarios(data);
          setSelectedScenario(data[0].scenario_id);
        }
      })
      .catch((err) => {
        console.error('Failed to load scenarios:', err);
        if (active) setErrorMessage(`Không tải được kịch bản (${cleanErrorText(err)}). Kiểm tra backend bằng scripts/check_installation.py.`);
      });
    return () => { active = false; };
  }, [mode]);

  // 2. Fetch full graph and evidence when scenario changes in Legacy mode
  const loadScenarioData = (scenId: string) => {
    if (mode !== 'legacy') return;
    const token = epoch.current;
    const controller = new AbortController();
    abortRef.current = controller;
    setSelectedNode(null);
    setErrorMessage(null);

    fetch(`/api/graph?scenario_id=${encodeURIComponent(scenId)}`, { signal: controller.signal })
      .then(async (res) => {
        if (!res.ok) {
          const body = await res.json().catch(() => null);
          throw new Error(`HTTP ${res.status}${formatFailureDetail(body)}`);
        }
        return res.json();
      })
      .then((data) => {
        if (token === epoch.current && data.elements) {
          setGraphElements(data.elements);
        }
      })
      .catch((err) => { if (!controller.signal.aborted && token === epoch.current) setErrorMessage(`Không tải được đồ thị: ${cleanErrorText(err)}`); });

    fetch(`/api/evidence?scenario_id=${encodeURIComponent(scenId)}`, { signal: controller.signal })
      .then(async (res) => {
        if (!res.ok) {
          const body = await res.json().catch(() => null);
          throw new Error(`HTTP ${res.status}${formatFailureDetail(body)}`);
        }
        return res.json();
      })
      .then((data) => {
        if (token === epoch.current && data.evidence_items) {
          setEvidenceItems(data.evidence_items);
        }
      })
      .catch((err) => { if (!controller.signal.aborted && token === epoch.current) setErrorMessage(`Không tải được bằng chứng: ${cleanErrorText(err)}`); });
  };

  useEffect(() => {
    if (mode !== 'legacy' || !selectedScenario) return;
    loadScenarioData(selectedScenario);
    return () => { epoch.current += 1; cancelPendingAbort(); };
  }, [selectedScenario, mode]);

  const handleExperimental = async (query: string, preset?: ExperimentalPreset,
    selection?: { scenario_id: string; branch: ExperimentalBranch }) => {
    if (savedView) { setErrorMessage('Đang xem bản đã lưu, không gửi yêu cầu LLM. Nhấp nút thoát xem bản lưu để đặt câu hỏi mới.'); return; }
    if (inFlight.current || !query.trim()) return;
    clearResult({ keepSavedView: true });
    inFlight.current = true;
    const token = epoch.current;
    const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    abortRef.current = controller;
    const request = { query: query.trim(), scenario_id: selection?.scenario_id || selectedScenario, branch: selection?.branch || branch };
    setIsLoading(true);
    try {
      const response = preset
        ? await experimentalApi<ExperimentalResponse>(
            `saved?case_id=${encodeURIComponent(preset.case_id)}&branch=${request.branch}`,
            controller ? { signal: controller.signal } : undefined,
          )
        : await runExperimental(
            request,
            liveEnabled,
            data => { if (token === epoch.current) setConfiguration(data); },
            controller?.signal,
          );
      assertCurrentRequest(response, request);
      if (token === epoch.current) {
        setExperimentalResponse({ ...response, display_origin: preset ? 'saved' : 'fresh' });
        setConfiguration(previous => previous ? { ...previous, ...response.configuration } : previous);
        if (preset && savedStudyViewer && typeof window !== 'undefined' && window.history?.replaceState) {
          window.history.replaceState(null, '', `/?saved=${encodeURIComponent(preset.case_id)}&branch=${encodeURIComponent(request.branch)}`);
        }
      }
    } catch (err: any) {
      if (err?.name === 'AbortError') return;
      if (token === epoch.current) setErrorMessage(cleanErrorText(err));
    } finally {
      if (token === epoch.current) {
        inFlight.current = false;
        setIsLoading(false);
        abortRef.current = null;
      }
    }
  };

  const loadDemo = async (preset: ExperimentalPreset, verifiedConfig = configuration) => {
    if (!verifiedConfig || !initialOfflineDemo(verifiedConfig) || inFlight.current) return;
    setSelectedScenario(preset.scenario_id); setExperimentalQuery(preset.query); setBranch('graphrag'); setLiveEnabled(false);
    await handleExperimental(preset.query, undefined, { scenario_id: preset.scenario_id, branch: 'graphrag' });
  };

  // 3. Handle Threat Hunting query from ChatPanel (Legacy mode: preserve scenario evidenceItems!)
  const handleHunt = async (query: string, enforceGate: boolean, useLLM: boolean): Promise<HuntResponse | null> => {
    if (mode !== 'legacy' || inFlight.current) return null;
    clearResult({ keepLegacyEvidence: true });
    inFlight.current = true;
    const token = epoch.current;
    const controller = new AbortController();
    abortRef.current = controller;
    setIsLoading(true);
    setErrorMessage(null);
    try {
      const resp = await fetch('/api/hunt', {
        method: 'POST',
        signal: controller.signal,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          query,
          scenario_id: selectedScenario,
          enforce_gate: enforceGate,
          use_llm: useLLM,
        }),
      });

      if (!resp.ok) {
        const errBody = await resp.json().catch(() => null);
        throw new Error(`HTTP ${resp.status}${formatFailureDetail(errBody)}`);
      }

      const data: HuntResponse = await resp.json();
      if (token !== epoch.current) return null;

      if (data.status !== 'abstained' && data.subgraph && data.subgraph.elements.length > 0) {
        setGraphElements(data.subgraph.elements);
        const firstNode = data.subgraph.elements.find((el) => !el.data.source);
        if (firstNode) {
          setSelectedNode(firstNode.data);
        }
      }

      return data;
    } catch (err: any) {
      if (controller.signal.aborted) return null;
      console.error('Hunt request failed:', err);
      if (token === epoch.current) setErrorMessage(`Lỗi truy vấn: ${cleanErrorText(err)}`);
      return null;
    } finally {
      if (token === epoch.current) {
        inFlight.current = false;
        setIsLoading(false);
        abortRef.current = null;
      }
    }
  };

  return (
    <div className="dashboard-viewport flex items-center justify-center w-full min-h-0 min-w-0 p-3 overflow-hidden select-none bg-cover bg-center text-soc-text">
      {/* Floating Glass Window Container */}
      <div className="flex flex-col h-full min-h-0 min-w-0 w-full max-w-[1920px] glass-panel border rounded-2xl overflow-hidden shadow-2xl relative">
        {/* Glass Header */}
        <header className="min-h-12 shrink-0 min-w-0 border-b px-4 py-2 flex flex-wrap gap-2 items-center justify-between z-10 glass-card" style={{ borderColor: 'var(--border-glass)' }}>
          {/* Left: Cyber Graph Shield Logo & Title */}
          <div className="flex items-center gap-3">
            <CyberGraphShieldIcon className="w-6 h-6" />
            <div className="flex items-center gap-2">
              <span className="font-bold text-xs tracking-wider uppercase font-mono text-soc-text">SOC THREAT HUNTING</span>
              <span className="text-[10px] text-soc-muted font-mono hidden md:inline">• GraphRAG &amp; LLM Co-Pilot</span>
            </div>
            <div className="flex items-center gap-1.5 text-[10px] font-mono text-soc-success bg-emerald-500/15 border border-emerald-500/35 px-2 py-0.5 rounded-full font-semibold">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
              <span>{sourceReviewMode ? 'Demo dữ liệu thật' : benchmarkViewer ? 'Benchmark v15' : mode === 'experimental' ? 'Experimental' : 'Legacy'}</span>
            </div>
          </div>

          {/* Right: Actions & Theme Toggle */}
          <div className="flex items-center gap-2 text-xs">
            <button type="button" onClick={resetLayout} className="glass-card border px-2 py-1.5 rounded-xl text-[11px] text-soc-accent hover:opacity-85 whitespace-nowrap font-medium transition"
              title="Khôi phục chiều rộng ba cột và chiều cao cấu hình chat">Khôi phục bố cục</button>
            {errorMessage ? (
              <div className="flex items-center gap-1.5 text-soc-danger text-[10px] font-mono bg-rose-500/10 px-2.5 py-1 rounded-lg border border-rose-500/35 max-w-[360px] select-text">
                <span role="alert" className="max-h-20 overflow-auto whitespace-pre-wrap break-words">⚠️ {errorMessage}</span>
                <button type="button" aria-label="Đóng thông báo lỗi" onClick={() => setErrorMessage(null)} className="shrink-0 font-bold hover:opacity-75 px-1">×</button>
              </div>
            ) : (
              <div className="hidden sm:flex items-center gap-1.5 text-[10px] font-mono text-soc-muted">
                <span className="w-1.5 h-1.5 rounded-full bg-cyan-400" />
                <span>{sourceReviewMode ? 'Phân tích offline · không gọi LLM' : benchmarkViewer ? 'Kết quả đã lưu' : `Backend: ${mode === 'experimental' ? '/experimental-api' : '127.0.0.1:8000'}`}</span>
              </div>
            )}

            {!benchmarkViewer && <button
              type="button"
              aria-label={sourceReviewMode ? 'Mở lại demo của kịch bản đang chọn' : mode === 'experimental' ? 'Xóa kết quả hiện tại' : 'Tải lại toàn cảnh đồ thị'}
              onClick={() => {
                const preset = sourceReviewMode ? configuration?.presets.find(p => p.scenario_id === selectedScenario) : null;
                if (preset) { void loadDemo(preset); return; }
                clearResult();
                if (mode === 'legacy') loadScenarioData(selectedScenario);
              }}
              disabled={isLoading}
              className="flex items-center gap-1.5 text-soc-muted hover:text-soc-text glass-card border px-2.5 py-1.5 rounded-xl transition text-[11px] font-mono shadow-sm disabled:opacity-50"
              title={sourceReviewMode ? 'Mở lại demo của kịch bản đang chọn' : mode === 'experimental' ? 'Xóa kết quả hiện tại' : 'Tải lại toàn cảnh đồ thị'}
            >
              <RefreshIcon className="w-3 h-3 text-soc-accent" />
              <span className="hidden sm:inline">{sourceReviewMode ? 'Mở lại demo' : mode === 'experimental' ? 'Xóa kết quả' : 'Toàn cảnh'}</span>
            </button>}

            {/* Theme Toggle Button */}
            <button
              type="button"
              aria-label={theme === 'dark' ? 'Chuyển sang Giao diện Sáng' : 'Chuyển sang Giao diện Tối'}
              onClick={toggleTheme}
              className="p-1.5 glass-card border text-soc-muted hover:text-soc-text rounded-xl transition shadow-sm"
              title={theme === 'dark' ? 'Chuyển sang Giao diện Sáng' : 'Chuyển sang Giao diện Tối'}
            >
              {theme === 'dark' ? <SunIcon className="w-4 h-4 text-amber-400" /> : <MoonIcon className="w-4 h-4 text-sky-600" />}
            </button>
          </div>
        </header>

        {/* Narrow Viewport Tab Switcher (< 900px) */}
        {isNarrowViewport && (
          <nav aria-label="Chuyển cột giao diện hẹp" className="shrink-0 grid grid-cols-3 gap-1 p-1.5 border-b soc-subtle text-[11px] font-mono">
            {([
              ['evidence', '1. Bằng chứng'],
              ['graph', '2. Đồ thị'],
              ['chat', '3. Phân tích'],
            ] as const).map(([key, label]) => (
              <button
                key={key}
                type="button"
                aria-pressed={mobilePane === key}
                onClick={() => setMobilePane(key)}
                className={`py-1.5 rounded-lg border font-semibold transition ${mobilePane === key ? 'bg-cyan-500/15 border-cyan-500/45 text-soc-accent' : 'border-transparent text-soc-muted'}`}
              >
                {label}
              </button>
            ))}
          </nav>
        )}

        {/* Main 3-Pane Layout: Left (Evidence) | Center (Graph) | Right (Chat) */}
        <div className="flex-1 min-h-0 min-w-0 overflow-auto">
        <main
          ref={splitRef}
          className="dashboard-splits h-full grid grid-rows-[minmax(0,1fr)] overflow-hidden"
          style={isNarrowViewport
            ? { minHeight: 420, gridTemplateColumns: 'minmax(0, 1fr)' }
            : { minWidth: MIN_LAYOUT_WIDTH, minHeight: 440, gridTemplateColumns: `${widths[0]}px ${DIVIDER_SIZE}px ${widths[1]}px ${DIVIDER_SIZE}px ${widths[2]}px` }}
        >
          {/* Left Column: Forensic Evidence Sidebar */}
          <section
            id="evidence-pane"
            hidden={isNarrowViewport && mobilePane !== 'evidence'}
            className="h-full min-h-0 overflow-hidden min-w-0"
          >
            <EvidenceSidebar
              selectedNode={selectedNode}
              evidenceItems={evidenceItems}
              theme={theme}
              experimental={mode === 'experimental' ? { response: experimentalResponse } : undefined}
            />
          </section>

          <div hidden={isNarrowViewport} className="h-full">
            <PaneDivider orientation="vertical" label="Đổi chiều rộng bằng chứng và đồ thị" controls="evidence-pane graph-pane"
              value={widths[0]} min={COLUMN_MINIMUMS[0]} max={widths[0] + widths[1] - COLUMN_MINIMUMS[1]}
              onDelta={delta => setColumns(resizeColumns(widths, 0, delta))} onReset={resetLayout} />
          </div>

          {/* Center Column: Cytoscape Knowledge Graph Canvas */}
          <section
            id="graph-pane"
            hidden={isNarrowViewport && mobilePane !== 'graph'}
            className="h-full min-h-0 p-2.5 overflow-hidden min-w-0 flex flex-col gap-2"
            data-testid="graph-pane"
            data-element-count={displayedGraph.length}
          >
            {sourceReviewMode && <div className="shrink-0 flex justify-between gap-2 px-2 py-1 text-[10px] text-soc-muted"><span>ĐỒ THỊ QUAN HỆ · {branch === 'graphrag' ? 'theo nguồn truy xuất' : 'chọn GraphRAG để khám phá'}</span><span>{displayedGraph.filter(e => !e.data.source).length} nodes</span></div>}
            <div className="flex-1 min-h-0">
            {displayedGraph.length > 0 ? (
              <CytoscapeGraph
                elements={displayedGraph}
                onSelectNode={(nodeData) => setSelectedNode(nodeData)}
                selectedNodeId={selectedNode?.id}
                theme={theme}
                animateLayout={!benchmarkViewer}
              />
            ) : (
              <div className="w-full h-full flex flex-col items-center justify-center text-soc-muted border rounded-2xl glass-card">
                {isLoading && <div className="animate-spin text-soc-accent mb-2">⏳</div>}
                <p className="text-xs font-mono text-center px-5 leading-relaxed" data-testid="graph-empty">{
                  benchmarkViewer
                    ? (isLoading ? 'Đang đọc đồ thị của lượt này…' : 'Lượt này không có nút hoặc cạnh đã lưu.')
                    : mode === 'legacy'
                    ? (isLoading ? 'Đang nạp đồ thị tri thức...' : errorMessage ? 'Không nạp được đồ thị từ backend Legacy.' : 'Chưa có phần tử đồ thị cho truy vấn / kịch bản này.')
                    : experimentalResponse?.graph_availability?.status === 'unavailable' ? experimentalResponse.graph_availability.message
                    : isLoading ? 'Đang xử lý câu hỏi mới; graph cũ đã được xóa.'
                    : experimentalResponse?.outcome === 'abstain' ? 'Truy vấn abstain — chưa có đồ thị quan hệ cho câu hỏi này.'
                    : branch === 'rag' ? 'RAG chỉ dùng retrieval evidence; không có graph.'
                    : sourceReviewMode ? 'Đang chuẩn bị đồ thị. Chọn một kịch bản Demo để bắt đầu trình diễn.'
                    : 'Gửi câu hỏi hoặc chọn bản lưu ở nhánh GraphRAG để hiển thị đồ thị quan hệ.'
                }</p>
              </div>
            )}
            </div>
          </section>

          <div hidden={isNarrowViewport} className="h-full">
            <PaneDivider orientation="vertical" label="Đổi chiều rộng đồ thị và chat" controls="graph-pane chat-pane"
              value={widths[1]} min={COLUMN_MINIMUMS[1]} max={widths[1] + widths[2] - COLUMN_MINIMUMS[2]}
              onDelta={delta => setColumns(resizeColumns(widths, 1, delta))} onReset={resetLayout} />
          </div>

          {/* Right Column: Threat Hunting Chat Panel */}
          <section
            id="chat-pane"
            hidden={isNarrowViewport && mobilePane !== 'chat'}
            className="h-full min-h-0 overflow-hidden min-w-0"
          >
            {benchmarkViewer ? <SavedBenchmarkAnswer questionId={savedQuestionId} question={experimentalQuery}
              branch={branch} presets={configuration?.presets || []} response={experimentalResponse} isLoading={isLoading}
              onSelect={(qid, target) => void loadSavedStudyCase(qid, target)} /> : <ChatPanel
              key={mode === 'legacy' ? selectedScenario : 'experimental'}
              scenarios={scenarios}
              selectedScenario={selectedScenario}
              onSelectScenario={selectScenario}
              onHunt={handleHunt}
              isLoading={isLoading}
              theme={theme}
              settingsRatio={settingsRatio}
              onSettingsRatioChange={setSettingsRatio}
              mode={mode}
              onModeChange={selectMode}
              experimental={mode === 'experimental' ? {
                configuration, response: experimentalResponse, branch, query: experimentalQuery, liveEnabled,
                savedView,
                onSavedView: () => showSavedResult(),
                onExitSavedView: () => exitSavedView(),
                error: errorMessage,
                onBranchChange: value => {
                  setBranch(value);
                  if (sourceReviewMode && experimentalQuery.trim()) {
                    void handleExperimental(experimentalQuery, undefined, { scenario_id: selectedScenario, branch: value });
                    return;
                  }
                  if (savedStudyViewer) {
                    const matched = configuration?.presets.find(p => p.query === experimentalQuery.trim() && p.scenario_id === selectedScenario)
                      || configuration?.presets.find(p => p.scenario_id === selectedScenario);
                    if (matched) {
                      void loadSavedStudyCase(matched.case_id, value);
                      return;
                    }
                  }
                  clearResult();
                },
                onQueryChange: value => { if (!sourceReviewMode) clearResult(); setExperimentalQuery(value); },
                onDemo: preset => loadDemo(preset),
                onPreset: preset => {
                  if (savedStudyViewer) {
                    void loadSavedStudyCase(preset.case_id, branch);
                    return;
                  }
                  clearResult();
                  setSelectedScenario(preset.scenario_id);
                  setExperimentalQuery(preset.query);
                },
                onProfileChange: async profile => {
                  if (inFlight.current) return;
                  const previousProfile = getArtifactProfile();
                  const previousConfig = configuration;
                  clearResult();
                  setLiveEnabled(false);
                  selectArtifactProfile(profile);
                  const token = epoch.current;
                  inFlight.current = true;
                  setIsLoading(true);
                  try {
                    const data = await experimentalApi<ExperimentalConfiguration>('config', undefined, { profile });
                    if (token === epoch.current) {
                      setConfiguration(data);
                    }
                  } catch (err) {
                    if (token === epoch.current) {
                      selectArtifactProfile(previousProfile);
                      setConfiguration(previousConfig);
                      setErrorMessage(cleanErrorText(err));
                    }
                  } finally {
                    if (token === epoch.current) {
                      inFlight.current = false;
                      setIsLoading(false);
                    }
                  }
                },
                onLiveChange: value => { clearResult(); setLiveEnabled(value); },
                onHunt: query => handleExperimental(query),
                onReplay: preset => handleExperimental(preset.query, preset),
              } : undefined}
            />}
          </section>
        </main>
        </div>

        {/* Footer */}
        <footer className="h-7 shrink-0 min-w-0 border-t px-4 flex items-center justify-between text-[10px] font-mono text-soc-muted glass-card select-none" style={{ borderColor: 'var(--border-glass)' }}>
          <div>Chọn kịch bản · khám phá quan hệ · đối chiếu bằng chứng nguồn</div>

          <div className="flex items-center gap-2">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
            <span className="text-soc-success font-semibold uppercase">Học viện Kỹ thuật Mật mã — 2026</span>
          </div>
        </footer>
      </div>
    </div>
  );
};

export default App;
