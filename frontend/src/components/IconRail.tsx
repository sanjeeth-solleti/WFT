import React from 'react';
import {
  LayoutDashboard,
  Layers,
  Clock,
  Activity,
  FolderTree,
  Cpu,
  Database,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import { TabType } from './TopNavBar';

interface RailItem {
  id: TabType;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

// Left navigation rail entries (Console / Execution Logs pinned at the bottom)
export const RAIL_ITEMS: RailItem[] = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'artifacts', label: 'Artifacts', icon: Layers },
  { id: 'timeline', label: 'Timeline', icon: Clock },
  { id: 'eventlogs', label: 'Event Logs', icon: Activity },
  { id: 'filesystem', label: 'File System', icon: FolderTree },
  { id: 'regripper', label: 'Registry', icon: Cpu },
  { id: 'bulkextractor', label: 'Bulk Extractor', icon: Database },
  { id: 'malware', label: 'Malware', icon: ShieldAlert },
];

// Compact count format: exact below 100k so tests/sidebar can compare verbatim,
// compact ("123.4k" / "1.2M") above to keep the 52px rail uncluttered.
export function formatRailCount(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 100_000) return `${(n / 1_000).toFixed(1)}k`;
  return n.toLocaleString('en-US');
}

interface IconRailProps {
  activeTab: TabType;
  onChangeTab: (tab: TabType) => void;
  counts: Partial<Record<TabType, number>>;
  isProcessingRunning?: boolean;
}

export const IconRail: React.FC<IconRailProps> = ({
  activeTab,
  onChangeTab,
  counts,
  isProcessingRunning = false,
}) => {
  return (
    <aside
      data-testid="icon-rail"
      className="w-[52px] shrink-0 bg-panel border-r border-line2 flex flex-col items-center py-2 gap-1 select-none z-40"
    >
      {/* Brand mark */}
      <div
        className="w-8 h-8 rounded-[10px] bg-gradient-to-br from-indigo-500 to-indigo-700 flex items-center justify-center shadow-sm mb-1.5 shrink-0"
        title="Windows Forensic Toolkit (WFT)"
      >
        <span className="text-white font-black text-[12px] leading-none tracking-tight">W</span>
      </div>

      {RAIL_ITEMS.map((item) => {
        const Icon = item.icon;
        const isActive = activeTab === item.id;
        const count = counts[item.id] || 0;
        return (
          <button
            key={item.id}
            type="button"
            data-testid={`rail-nav-${item.id}`}
            onClick={() => onChangeTab(item.id)}
            className={`rail-item ${isActive ? 'active' : ''}`}
            title={`Open ${item.label}`}
            aria-label={`Open ${item.label}`}
            aria-current={isActive ? 'page' : undefined}
          >
            <Icon className="w-[17px] h-[17px]" />
            {count > 0 && (
              <span className="absolute -top-1 -right-1.5 min-w-[16px] px-1 py-[1.5px] rounded-full bg-accent text-white text-[8px] leading-none font-mono font-bold border-2 border-panel text-center">
                {formatRailCount(count)}
              </span>
            )}
            <span className="rail-tip">{item.label}</span>
          </button>
        );
      })}

      {/* Execution Logs pinned at the bottom */}
      <button
        type="button"
        data-testid="rail-nav-process"
        onClick={() => onChangeTab('process')}
        className={`rail-item mt-auto ${activeTab === 'process' ? 'active' : ''}`}
        title={isProcessingRunning ? 'Pipeline Running — Open Execution Logs' : 'Open Execution Logs'}
        aria-label="Open Execution Logs"
        aria-current={activeTab === 'process' ? 'page' : undefined}
      >
        <Terminal className="w-[17px] h-[17px]" />
        {isProcessingRunning && (
          <span className="absolute -top-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-emerald-400 animate-pulse border-2 border-panel" />
        )}
        <span className="rail-tip">Execution Logs</span>
      </button>
    </aside>
  );
};

export default IconRail;
