import React from 'react';

export const VIEW_LABELS: Record<string, string> = {
  dashboard: 'Case Dashboard',
  artifacts: 'Artifacts',
  regripper: 'Registry',
  bulkextractor: 'Bulk Extractor',
  eventlogs: 'Event Logs',
  filesystem: 'File System',
  malware: 'Malware',
  timeline: 'Timeline',
  process: 'Process Evidence',
};

interface StatusBarProps {
  caseId: string;
  view: string;
  totalRows: number;
  isProcessing: boolean;
  isRefreshing: boolean;
  hasCase: boolean;
}

const StatusBar: React.FC<StatusBarProps> = ({
  caseId,
  view,
  totalRows,
  isProcessing,
  isRefreshing,
  hasCase,
}) => {
  return (
    <footer className="order-4 shrink-0 h-7 px-3 flex items-center justify-between gap-4 bg-panel border-t border-line2 text-[10.5px] font-mono text-dim select-none">
      <div className="flex items-center gap-4 min-w-0">
        <span className="flex items-center gap-1.5 shrink-0">
          <span className="w-1.5 h-1.5 rounded-full bg-accent inline-block" aria-hidden="true" />
          <span className="font-bold text-ink/90 truncate max-w-[320px]" title={caseId || undefined}>
            {hasCase ? caseId : 'No Active Case'}
          </span>
        </span>
        <span className="hidden sm:inline shrink-0" title="Active Forensic View">
          {VIEW_LABELS[view] || view}
        </span>
      </div>
      <div className="flex items-center gap-4 shrink-0">
        {hasCase && (
          <span title="Total evidence rows across all artifacts">
            {totalRows.toLocaleString()} rows
          </span>
        )}
        {isProcessing ? (
          <span className="flex items-center gap-1.5 text-amber-600 dark:text-amber-400 font-semibold">
            <span className="w-1.5 h-1.5 rounded-full bg-amber-500 animate-pulse inline-block" aria-hidden="true" />
            Processing Evidence…
          </span>
        ) : isRefreshing ? (
          <span className="flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-accent animate-pulse inline-block" aria-hidden="true" />
            Refreshing…
          </span>
        ) : (
          <span className="flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 inline-block" aria-hidden="true" />
            Ready
          </span>
        )}
        <span className="text-dim/70 hidden md:inline">WFT 2.0</span>
      </div>
    </footer>
  );
};

export default StatusBar;
