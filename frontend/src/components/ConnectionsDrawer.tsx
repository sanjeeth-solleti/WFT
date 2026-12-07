import React, { useEffect, useRef, useState, useMemo } from 'react';
import cytoscape, { Core } from 'cytoscape';
import {
  Network,
  X,
  Maximize2,
  Search,
  RefreshCw,
  Layers,
} from 'lucide-react';
import {
  apiClient,
  ConnectionsResponse,
} from '../api/client';
import { formatArtifactTimestampSec } from '../utils/displayTime';

interface ConnectionsDrawerProps {
  caseId: string;
  activeEntity: string;
  entityType?: string;
  onSelectEntity: (entityValue: string) => void;
  onNavigateToSource?: (sourceTable: string, sourceRowId: number, entityValue?: string) => void;
  onClose?: () => void;
  isFullScreen?: boolean;
  width?: number;
}

export const ConnectionsDrawer: React.FC<ConnectionsDrawerProps> = ({
  caseId,
  activeEntity,
  onSelectEntity,
  onNavigateToSource,
  onClose,
  isFullScreen = false,
  width,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);

  const [data, setData] = useState<ConnectionsResponse | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [searchInput, setSearchInput] = useState('');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [layoutName, setLayoutName] = useState<'concentric' | 'cose' | 'circle' | 'breadthfirst'>('concentric');
  const [isDark, setIsDark] = useState<boolean>(() =>
    typeof document !== 'undefined' && document.documentElement.classList.contains('dark')
  );

  useEffect(() => {
    if (typeof document === 'undefined') return;
    const syncTheme = () => {
      setIsDark(document.documentElement.classList.contains('dark'));
    };
    syncTheme();
    const observer = new MutationObserver(syncTheme);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
    return () => observer.disconnect();
  }, []);

  // Fetch connections data
  useEffect(() => {
    if (!caseId) return;

    let isMounted = true;
    setIsLoading(true);
    setError(null);

    apiClient
      .getEntityConnections(caseId, activeEntity || undefined)
      .then((res) => {
        if (isMounted) {
          setData(res);
          setSelectedNodeId(null);
        }
      })
      .catch((err) => {
        if (isMounted) {
          setError(err instanceof Error ? err.message : String(err));
          setData(null);
        }
      })
      .finally(() => {
        if (isMounted) setIsLoading(false);
      });

    return () => {
      isMounted = false;
    };
  }, [caseId, activeEntity]);

  // Initialize & render Cytoscape
  useEffect(() => {
    if (!containerRef.current || !data) return;

    if (cyRef.current) {
      try {
        cyRef.current.destroy();
      } catch {
        // ignore teardown errors
      }
      cyRef.current = null;
    }

    const uniqueNodesMap = new Map<string, any>();
    for (const n of data.nodes || []) {
      if (n?.data?.id && !uniqueNodesMap.has(n.data.id)) {
        uniqueNodesMap.set(n.data.id, n.data);
      }
    }

    const uniqueEdgesMap = new Map<string, any>();
    for (const e of data.edges || []) {
      if (
        e?.data?.id &&
        e.data.source &&
        e.data.target &&
        uniqueNodesMap.has(e.data.source) &&
        uniqueNodesMap.has(e.data.target) &&
        !uniqueEdgesMap.has(e.data.id)
      ) {
        uniqueEdgesMap.set(e.data.id, e.data);
      }
    }

    const elements = [
      ...Array.from(uniqueNodesMap.values()).map((d) => ({
        group: 'nodes' as const,
        data: d,
      })),
      ...Array.from(uniqueEdgesMap.values()).map((d) => ({
        group: 'edges' as const,
        data: d,
      })),
    ];

    if (elements.length === 0) return;

    let rafId: number | null = null;

    try {
      const cy = cytoscape({
        container: containerRef.current,
        elements,
        boxSelectionEnabled: false,
        autounselectify: false,
        style: [
          // Primary Center Entity Node
          {
            selector: 'node[type = "PRIMARY_ENTITY"]',
            style: {
              'background-color': isDark ? '#0284c7' : '#0284c7',
              'border-color': isDark ? '#38bdf8' : '#0369a1',
              'border-width': 2,
              label: 'data(label)',
              color: isDark ? '#f8fafc' : '#0f172a',
              'font-size': '11px',
              'font-family': 'monospace',
              'text-valign': 'center',
              'text-halign': 'center',
              'text-outline-color': isDark ? '#0f172a' : '#ffffff',
              'text-outline-width': 2,
              width: 48,
              height: 48,
            },
          },
          // Artifact Nodes (Category radiating)
          {
            selector: 'node[type = "ARTIFACT_NODE"]',
            style: {
              'background-color': isDark ? '#334155' : '#475569',
              'border-color': isDark ? '#64748b' : '#334155',
              'border-width': 1.5,
              label: 'data(label)',
              color: isDark ? '#e2e8f0' : '#334155',
              'font-size': '10px',
              'font-family': 'monospace',
              'text-valign': 'bottom',
              'text-margin-y': 4,
              'text-outline-color': isDark ? '#0f172a' : '#ffffff',
              'text-outline-width': 1.5,
              width: 30,
              height: 30,
            },
          },
          // Edges
          {
            selector: 'edge',
            style: {
              width: 1.5,
              'line-color': isDark ? '#475569' : '#94a3b8',
              'curve-style': 'bezier',
              'target-arrow-shape': 'triangle',
              'target-arrow-color': isDark ? '#64748b' : '#64748b',
              'arrow-scale': 0.8,
              label: 'data(label)',
              'font-size': '8.5px',
              'font-family': 'monospace',
              color: isDark ? '#cbd5e1' : '#475569',
              'text-outline-color': isDark ? '#0f172a' : '#ffffff',
              'text-outline-width': 1,
            },
          },
          // Selected Node
          {
            selector: 'node:selected',
            style: {
              'border-color': isDark ? '#38bdf8' : '#0284c7',
              'border-width': 3,
            },
          },
        ] as any,
        layout: {
          name: layoutName,
          padding: 30,
          animate: false,
        },
      });

      cy.on('tap', 'node', (evt) => {
        const node = evt.target;
        setSelectedNodeId(node.id());
        const nodeData = node.data();
        if (nodeData.type === 'PRIMARY_ENTITY' && nodeData.label !== activeEntity) {
          onSelectEntity(nodeData.label);
        }
      });

      cyRef.current = cy;
      rafId = requestAnimationFrame(() => {
        if (cyRef.current && containerRef.current && containerRef.current.clientWidth > 0) {
          try {
            cyRef.current.resize();
            cyRef.current.fit(undefined, 30);
          } catch {
            // ignore headless viewport timing issues
          }
        }
      });
    } catch (err) {
      console.error('Cytoscape rendering failed:', err);
    }

    return () => {
      if (rafId !== null) cancelAnimationFrame(rafId);
      if (cyRef.current) {
        try {
          cyRef.current.destroy();
        } catch {
          // ignore
        }
        cyRef.current = null;
      }
    };
  }, [data, layoutName, activeEntity, onSelectEntity, isDark]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (searchInput.trim()) {
      onSelectEntity(searchInput.trim());
      setSearchInput('');
    }
  };

  const handleFit = () => {
    if (cyRef.current) {
      cyRef.current.fit();
    }
  };

  const displayedOccurrences = useMemo(() => {
    if (!data?.occurrences) return [];
    if (!selectedNodeId || !selectedNodeId.startsWith('artifact_')) {
      return data.occurrences;
    }
    const clickedLabel = cyRef.current?.getElementById(selectedNodeId)?.data('label');
    if (!clickedLabel) return data.occurrences;
    return data.occurrences.filter((o) => o.artifact_name === clickedLabel);
  }, [data?.occurrences, selectedNodeId]);

  if (!caseId) {
    return (
      <aside
        className={`bg-panel border-l border-line flex flex-col items-center justify-center h-full select-none shadow-xl p-6 text-dim gap-3 ${
          isFullScreen ? 'w-full' : 'w-96 shrink-0'
        }`}
      >
        <Network className="w-10 h-10 text-slate-400 mb-1" />
        <span className="font-bold text-ink text-sm">No Active Case</span>
        <span className="text-xs text-dim text-center">
          Open or process a case to visualize entity connections.
        </span>
      </aside>
    );
  }

  return (
    <aside
      style={{ width: isFullScreen ? undefined : width ? `${width}px` : undefined }}
      className={`bg-panel border-l border-line flex flex-col h-full select-none shadow-xl ${
        isFullScreen ? 'w-full' : width ? 'shrink-0' : 'w-96 shrink-0'
      }`}
    >
      {/* Drawer Header */}
      <div className="h-12 px-3 bg-app border-b border-line flex items-center justify-between shrink-0">
        <div className="flex items-center gap-2 overflow-hidden">
          <div className="p-1.5 rounded bg-panel border border-line text-accent">
            <Network className="w-4 h-4" />
          </div>
          <div className="flex flex-col overflow-hidden">
            <span className="font-bold text-xs text-ink flex items-center gap-1.5 truncate">
              WFT Connections
            </span>
            <div className="flex items-center gap-1.5 overflow-hidden">
              <span className="text-[10px] font-mono text-accent truncate font-semibold">
                {activeEntity ? activeEntity : 'Cross-Artifact Hub Overview'}
              </span>
              {activeEntity && (
                <button
                  type="button"
                  onClick={() => onSelectEntity('')}
                  className="text-[9px] px-1.5 py-0.2 rounded bg-panel border border-line text-dim dark:text-ink/80 hover:text-accent font-mono shrink-0 cursor-pointer"
                  title="Return to Cross-Artifact Hub Overview"
                >
                  Hub Overview ✕
                </button>
              )}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            onClick={handleFit}
            className="p-1 rounded bg-white hover:bg-panel2 dark:bg-panel dark:hover:bg-panel2 border border-line text-ink dark:text-ink/80 text-xs cursor-pointer"
            title="Reset Graph Zoom / Fit"
          >
            <Maximize2 className="w-3.5 h-3.5" />
          </button>

          {onClose && !isFullScreen && (
            <button
              onClick={onClose}
              className="p-1 rounded hover:bg-line2 dark:hover:bg-panel2 text-dim hover:text-ink cursor-pointer"
              title="Close Drawer"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>
      </div>

      {/* Entity Search & Layout Controls */}
      <div className="p-2 border-b border-line bg-panel flex items-center gap-2">
        <form onSubmit={handleSearchSubmit} className="relative flex-1">
          <Search className="w-3 h-3 absolute left-2 top-2 text-slate-400" />
          <input
            type="text"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            placeholder="Search entity (EXE, IP, Hash)..."
            className="w-full bg-inset border border-line rounded pl-7 pr-2 py-1 text-xs text-ink placeholder-slate-400 font-mono focus:outline-none focus:border-accent"
          />
        </form>

        <select
          value={layoutName}
          onChange={(e) => setLayoutName(e.target.value as any)}
          className="bg-white dark:bg-app border border-line text-ink rounded px-2 py-1 text-xs font-mono focus:outline-none cursor-pointer"
          title="Graph Layout Algorithm"
        >
          <option value="concentric">Concentric</option>
          <option value="cose">Force Cose</option>
          <option value="circle">Circle</option>
          <option value="breadthfirst">Hierarchical</option>
        </select>
      </div>

      {/* Top 50 Quick Selection Carousel (when in overview mode) */}
      {!activeEntity && data?.top_entities && data.top_entities.length > 0 && (
        <div className="p-2 border-b border-line bg-inset">
          <span className="text-[10px] font-bold uppercase tracking-wider text-dim dark:text-dim block mb-1">
            Top Connected Forensic Hubs:
          </span>
          <div className="flex flex-wrap gap-1 max-h-20 overflow-y-auto">
            {data.top_entities.slice(0, 15).map((te) => (
              <button
                key={te.entity_value}
                onClick={() => onSelectEntity(te.entity_value)}
                className="text-[10px] font-mono px-2 py-0.5 rounded bg-white hover:bg-panel2 dark:bg-panel dark:hover:bg-panel2 text-ink border border-line flex items-center gap-1 transition-colors cursor-pointer shadow-2xs"
              >
                <span>{te.entity_value}</span>
                <span className="text-accent font-bold">({te.artifact_count})</span>
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Main Cytoscape Graph Canvas Area */}
      <div className={`relative bg-panel2 dark:bg-app flex-1 overflow-hidden ${isFullScreen ? 'min-h-[400px]' : 'min-h-[260px]'}`}>
        {isLoading && (
          <div className="absolute inset-0 bg-white/70 dark:bg-app/70 z-20 flex items-center justify-center">
            <RefreshCw className="w-5 h-5 text-accent animate-spin" />
          </div>
        )}

        {error ? (
          <div className="p-4 text-center text-[#991b1b] dark:text-red-400 text-xs font-mono">{error}</div>
        ) : !data || data.nodes.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center text-dim text-xs italic gap-2 p-4 text-center">
            <Network className="w-8 h-8 text-slate-400" />
            <span>No connections recorded for entity '{activeEntity}'.</span>
            <span className="text-[10px] text-slate-400">
              Run EZ tools and non-EZ parsers to index cross-artifact relationships.
            </span>
            {activeEntity && (
              <button
                type="button"
                onClick={() => onSelectEntity('')}
                className="mt-1 not-italic px-2.5 py-1 rounded bg-btn hover:bg-btnh text-white text-[11px] font-semibold cursor-pointer"
              >
                Return to Hub Overview
              </button>
            )}
          </div>
        ) : (
          <div ref={containerRef} className="w-full h-full" />
        )}
      </div>

      {/* Linked Evidentiary Records Section (Occurrences) */}
      <div className={`border-t border-line bg-panel flex flex-col ${isFullScreen ? 'h-64' : 'h-52'}`}>
        <div className="px-3 py-1.5 border-b border-line bg-app flex items-center justify-between text-xs">
          <div className="flex items-center gap-1.5 font-semibold text-ink">
            <Layers className="w-3.5 h-3.5 text-accent" />
            <span>Correlated Occurrences ({displayedOccurrences.length})</span>
          </div>
          {selectedNodeId && (
            <button
              onClick={() => setSelectedNodeId(null)}
              className="text-[10px] text-accent hover:underline font-mono cursor-pointer font-semibold"
            >
              Reset filter
            </button>
          )}
        </div>

        <div className="flex-1 overflow-y-auto p-2 space-y-1 text-xs font-mono select-text bg-inset">
          {displayedOccurrences.length === 0 ? (
            <div className="text-dim text-center py-4 italic text-[11px]">
              No individual occurrences matched.
            </div>
          ) : (
            displayedOccurrences.map((occ) => (
              <div
                key={occ.connection_id}
                onClick={() => onNavigateToSource?.(occ.source_table, occ.source_row_id, occ.entity_value)}
                className={`p-2 rounded bg-panel border border-line hover:border-accent flex flex-col gap-0.5 shadow-2xs transition-colors ${
                  onNavigateToSource ? 'cursor-pointer' : ''
                }`}
              >
                <div className="flex items-center justify-between text-[10px]">
                  <span className="font-semibold text-accent">{occ.artifact_name}</span>
                  <span className="text-dim">
                    {occ.timestamp_utc ? formatArtifactTimestampSec(occ.timestamp_utc) : 'No Timestamp'}
                  </span>
                </div>
                <div className="text-ink text-[11px] truncate">
                  {occ.context_label || occ.entity_value}
                </div>
                <div className="text-[9px] text-dim flex items-center gap-2">
                  <span>Table: {occ.source_table}</span>
                  <span>Row: #{occ.source_row_id}</span>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </aside>
  );
};
