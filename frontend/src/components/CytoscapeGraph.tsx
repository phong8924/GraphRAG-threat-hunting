import React, { useEffect, useRef } from 'react';
import cytoscape, { Core } from 'cytoscape';
import { CytoscapeElement } from '../types';
import { ZoomInIcon, ZoomOutIcon, MaximizeIcon } from './SvgIcons';
import { observeGraphResize } from '../graphResize';

interface Props {
  elements: CytoscapeElement[];
  onSelectNode: (nodeData: any) => void;
  selectedNodeId?: string;
  theme?: 'dark' | 'light';
  fitSignal?: number;
  animateLayout?: boolean;
}

function buildGraphStyles(isLight: boolean): any[] {
  const nodeTextColor = isLight ? '#0F172A' : '#F3F4F6';
  const nodeTextBg = isLight ? 'rgba(255, 255, 255, 0.92)' : 'rgba(17, 24, 39, 0.88)';
  const edgeColor = isLight ? '#94A3B8' : '#4B5563';
  const edgeArrowColor = isLight ? '#64748B' : '#6B7280';

  return [
    {
      selector: 'node',
      style: {
        'label': 'data(label)',
        'color': nodeTextColor,
        'font-size': '10px',
        'text-wrap': 'ellipsis',
        'text-max-width': '135px',
        'font-family': 'JetBrains Mono, ui-monospace, monospace',
        'text-valign': 'bottom',
        'text-margin-y': 5,
        'background-color': isLight ? '#CBD5E1' : '#374151',
        'border-width': 2,
        'border-color': isLight ? '#64748B' : '#1F2937',
        'width': 34,
        'height': 34,
        'text-background-opacity': 0.88,
        'text-background-color': nodeTextBg,
        'text-background-padding': '3px',
        'text-background-shape': 'roundrectangle',
      },
    },
    {
      selector: 'node[type = "process"]',
      style: { 'background-color': '#06B6D4', 'border-color': '#22D3EE', 'shape': 'roundrectangle' },
    },
    {
      selector: 'node[type = "account"]',
      style: { 'background-color': '#8B5CF6', 'border-color': '#A78BFA', 'shape': 'ellipse' },
    },
    {
      selector: 'node[type = "network_endpoint"]',
      style: { 'background-color': '#F59E0B', 'border-color': '#FBBF24', 'shape': 'diamond', 'width': 38, 'height': 38 },
    },
    {
      selector: 'node[type = "host"]',
      style: { 'background-color': '#3B82F6', 'border-color': '#60A5FA', 'shape': 'round-octagon' },
    },
    {
      selector: 'node[type = "evidence"]',
      style: { 'background-color': '#10B981', 'border-color': '#34D399', 'shape': 'hexagon' },
    },
    {
      selector: 'node[type = "fact"]',
      style: { 'background-color': '#14B8A6', 'border-color': '#2DD4BF', 'shape': 'round-diamond' },
    },
    {
      selector: 'node[type = "sigma_finding"]',
      style: { 'background-color': '#EC4899', 'border-color': '#F472B6', 'shape': 'pentagon' },
    },
    {
      selector: 'node[type = "mitre_assessment"]',
      style: { 'background-color': '#EF4444', 'border-color': '#F87171', 'shape': 'round-tag' },
    },
    {
      selector: 'node[type = "cti_report"]',
      style: { 'background-color': '#6366F1', 'border-color': '#818CF8', 'shape': 'vee', 'width': 36, 'height': 36 },
    },
    {
      selector: 'node[type = "limitation"], node[type = "behavior_concept"], node[type = "event_group"], node[type = "scenario"]',
      style: {
        'background-color': isLight ? '#94A3B8' : '#4B5563',
        'border-color': '#64748B',
        'shape': 'rectangle',
        'width': 28,
        'height': 28,
      },
    },
    {
      selector: 'node:selected',
      style: { 'border-color': isLight ? '#0284C7' : '#FFFFFF', 'border-width': 4 },
    },
    {
      selector: 'edge',
      style: {
        'label': 'data(label)',
        'font-size': '8px',
        'color': isLight ? '#475569' : '#9CA3AF',
        'font-family': 'JetBrains Mono, ui-monospace, monospace',
        'text-rotation': 'autorotate',
        'text-margin-y': -6,
        'width': 2,
        'line-color': edgeColor,
        'target-arrow-color': edgeArrowColor,
        'target-arrow-shape': 'triangle',
        'curve-style': 'bezier',
        'arrow-scale': 1.1,
      },
    },
    {
      selector: 'edge[type = "process_spawn"]',
      style: { 'line-color': '#06B6D4', 'target-arrow-color': '#06B6D4', 'width': 2.5 },
    },
    {
      selector: 'edge[type = "connected_to"]',
      style: { 'line-color': '#F59E0B', 'target-arrow-color': '#F59E0B', 'width': 2.2 },
    },
    {
      selector: 'edge[type = "attempted_authentication"]',
      style: { 'line-color': '#8B5CF6', 'target-arrow-color': '#8B5CF6', 'width': 2.2 },
    },
    {
      selector: 'edge[type = "supports_assessment"], edge[type = "supports"]',
      style: { 'line-color': '#EF4444', 'target-arrow-color': '#EF4444', 'line-style': 'dashed' },
    },
  ];
}

export const CytoscapeGraph: React.FC<Props> = ({
  elements,
  onSelectNode,
  selectedNodeId,
  theme = 'dark',
  fitSignal = 0,
  animateLayout = true,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);
  const onSelectNodeRef = useRef(onSelectNode);
  const userInteractedRef = useRef(false);
  const isLight = theme === 'light';

  useEffect(() => {
    onSelectNodeRef.current = onSelectNode;
  }, [onSelectNode]);

  useEffect(() => {
    if (!containerRef.current) return;
    userInteractedRef.current = false;

    const validNodeIds = new Set(
      elements.filter((el) => !('source' in el.data) && !('target' in el.data)).map((el) => el.data.id)
    );
    const safeElements = elements.filter((el) => {
      if ('source' in el.data || 'target' in el.data) {
        return Boolean(el.data.source && el.data.target && validNodeIds.has(el.data.source) && validNodeIds.has(el.data.target));
      }
      return true;
    });

    let stopResize: (() => void) | undefined;
    try {
      const cy = cytoscape({
        container: containerRef.current,
        elements: safeElements as any,
        style: buildGraphStyles(isLight),
        layout: {
          name: 'cose',
          animate: animateLayout,
          animationDuration: 350,
          nodeRepulsion: () => 400000,
          nodeOverlap: 20,
          idealEdgeLength: () => 90,
          edgeElasticity: () => 100,
          padding: 46,
        },
      });

      cy.on('tap', (evt) => {
        if (evt.target === cy) {
          onSelectNodeRef.current(null);
        } else if (evt.target.isNode?.()) {
          onSelectNodeRef.current(evt.target.data());
        }
      });

      cy.on('zoom pan drag', (evt) => {
        if (evt.originalEvent) {
          userInteractedRef.current = true;
        }
      });

      cyRef.current = cy;
      stopResize = observeGraphResize(containerRef.current, cy);
    } catch (err) {
      console.error('Cytoscape initialization error:', err);
    }

    return () => {
      stopResize?.();
      if (cyRef.current) {
        cyRef.current.destroy();
        cyRef.current = null;
      }
    };
  }, [elements, animateLayout]);

  // Update colors in-place on theme toggle without destroying node positions
  useEffect(() => {
    if (!cyRef.current) return;
    cyRef.current.style(buildGraphStyles(isLight)).update();
  }, [isLight]);

  // Sync selected node highlight across element reloads and theme updates
  useEffect(() => {
    if (!cyRef.current) return;
    cyRef.current.nodes().unselect();
    if (selectedNodeId) {
      cyRef.current.$id(selectedNodeId).select();
    }
  }, [selectedNodeId, elements, isLight]);

  // Respond to external fit shortcut ('G')
  useEffect(() => {
    if (!fitSignal || !cyRef.current) return;
    userInteractedRef.current = false;
    cyRef.current.fit(undefined, 46);
  }, [fitSignal]);

  const handleZoomIn = () => {
    userInteractedRef.current = true;
    cyRef.current?.zoom(cyRef.current.zoom() * 1.25);
  };
  const handleZoomOut = () => {
    userInteractedRef.current = true;
    cyRef.current?.zoom(cyRef.current.zoom() / 1.25);
  };
  const handleFit = () => {
    userInteractedRef.current = false;
    cyRef.current?.fit(undefined, 46);
  };

  return (
    <div className={`relative w-full h-full min-h-0 min-w-0 rounded-2xl overflow-hidden overscroll-none border ${isLight ? 'bg-[#F8FAFC]' : 'bg-[#080C14]'}`} style={{ borderColor: 'var(--border-glass)' }}>
      <div
        ref={containerRef}
        role="application"
        aria-label="Đồ thị tri thức truy tìm mối đe dọa"
        className="w-full h-full min-h-0 min-w-0 touch-none"
        data-testid="graph-canvas"
      />

      {/* Floating Zoom Controls */}
      <div className="absolute bottom-3 right-3 flex items-center gap-1 glass-card border rounded-full px-2 py-1 shadow-xl">
        <button
          type="button"
          aria-label="Phóng to đồ thị"
          onClick={handleZoomIn}
          className="p-1.5 text-soc-muted hover:text-soc-accent rounded-full transition"
          title="Phóng to"
        >
          <ZoomInIcon className="w-3.5 h-3.5" />
        </button>
        <div className="w-[1px] h-3 bg-gray-500/30" />
        <button
          type="button"
          aria-label="Thu nhỏ đồ thị"
          onClick={handleZoomOut}
          className="p-1.5 text-soc-muted hover:text-soc-accent rounded-full transition"
          title="Thu nhỏ"
        >
          <ZoomOutIcon className="w-3.5 h-3.5" />
        </button>
        <div className="w-[1px] h-3 bg-gray-500/30" />
        <button
          type="button"
          aria-label="Toàn cảnh đồ thị"
          onClick={handleFit}
          className="p-1.5 text-soc-muted hover:text-soc-accent rounded-full transition"
          title="Toàn cảnh"
        >
          <MaximizeIcon className="w-3.5 h-3.5" />
        </button>
      </div>

      {/* Complete Legend Badge */}
      <div className="absolute top-3 left-3 right-3 w-fit max-w-[calc(100%-1.5rem)] glass-card border rounded-xl px-3 py-1.5 text-[10px] font-mono text-soc-text flex flex-wrap items-center gap-x-3 gap-y-1 shadow-lg pointer-events-none">
        <div className="flex items-center gap-1"><span className="w-2 h-2 rounded-sm bg-[#06B6D4]" /><span>Process</span></div>
        <div className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-[#8B5CF6]" /><span>Account</span></div>
        <div className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-[#3B82F6]" /><span>Host</span></div>
        <div className="flex items-center gap-1"><span className="w-2 h-2 rotate-45 bg-[#F59E0B]" /><span>Endpoint</span></div>
        <div className="flex items-center gap-1"><span className="w-2 h-2 rounded-sm bg-[#10B981]" /><span>Evidence</span></div>
        <div className="flex items-center gap-1"><span className="w-2 h-2 rotate-45 bg-[#14B8A6]" /><span>Fact</span></div>
        <div className="flex items-center gap-1"><span className="w-2 h-2 rounded-sm bg-[#EC4899]" /><span>Sigma</span></div>
        <div className="flex items-center gap-1"><span className="w-2 h-2 rounded-sm bg-[#EF4444]" /><span>MITRE</span></div>
        <div className="flex items-center gap-1"><span className="w-2 h-2 rounded-sm bg-[#6366F1]" /><span>CTI</span></div>
        <div className="flex items-center gap-1"><span className="w-2 h-2 rounded-sm bg-[#64748B]" /><span>Concept / Event group / Limitation</span></div>
        <div className="flex items-center gap-1"><span className="w-3 border-t-2 border-[#8B5CF6]" /><span>Authentication</span></div>
        <div className="flex items-center gap-1"><span className="w-3 border-t-2 border-[#F59E0B]" /><span>Connection</span></div>
        <div className="flex items-center gap-1"><span className="w-3 border-t-2 border-dashed border-[#EF4444]" /><span>Supports</span></div>
      </div>
    </div>
  );
};
