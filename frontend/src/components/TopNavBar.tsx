import React, { useRef, useLayoutEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  PlusCircle,
  RefreshCw,
  HardDrive,
  Hash,
  Sun,
  Moon,
  Trash2,
  Download,
  FileCode,
  Network,
  Terminal,
  Settings,
  Globe,
} from 'lucide-react';
import { CaseSummary, apiClient } from '../api/client';
import { setDisplayTz, useDisplayTz } from '../utils/displayTime';

export type TabType =
  | 'dashboard'
  | 'artifacts'
  | 'regripper'
  | 'bulkextractor'
  | 'eventlogs'
  | 'filesystem'
  | 'malware'
  | 'timeline'
  | 'process';

interface TopNavBarProps {
  cases: CaseSummary[];
  currentCaseId: string;
  onSelectCase: (caseId: string) => void;
  onDeleteCase?: (caseId: string) => Promise<void> | void;
  activeTab: TabType;
  onChangeTab: (tab: TabType) => void;
  onOpenNewCaseModal: () => void;
  onOpenKeywordManager: () => void;
  onOpenToolPaths: () => void;
  onOpenConnections?: () => void;
  onExportCsv?: () => void;
  onExportHtmlReport?: () => void;
  onRefresh: () => void;
  isRefreshing?: boolean;
  isProcessingRunning?: boolean;
  totalArtifacts?: number;
  totalTimeline?: number;
  totalEvtx?: number;
  totalFileSystem?: number;
  totalMalwareHits?: number;
  totalRegRipperPlugins?: number;
  totalBulkExtractor?: number;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
}

const GHOST_BTN =
  'h-8 px-2.5 rounded-lg border border-transparent text-dim hover:text-ink hover:bg-panel2 inline-flex items-center gap-1.5 text-xs font-semibold transition-colors cursor-pointer shrink-0';

const ICON_BTN =
  'h-8 w-8 justify-center !px-0';

export const TopNavBar: React.FC<TopNavBarProps> = ({
  cases,
  currentCaseId,
  onSelectCase,
  onDeleteCase,
  onOpenNewCaseModal,
  onOpenKeywordManager,
  onOpenToolPaths,
  onOpenConnections,
  onExportCsv,
  onExportHtmlReport,
  onRefresh,
  isRefreshing = false,
  activeTab,
  onChangeTab,
  isProcessingRunning = false,
  theme,
  onToggleTheme,
}) => {
  const [isDeletingCase, setIsDeletingCase] = useState(false);
  const displayTz = useDisplayTz();
  const selectSlotRef = useRef<HTMLDivElement>(null);
  const [selectCoords, setSelectCoords] = useState<{ top: number; left: number; width: number; height: number }>({
    top: 9,
    left: 256,
    width: 190,
    height: 26,
  });

  useLayoutEffect(() => {
    const syncSlot = () => {
      if (selectSlotRef.current) {
        const r = selectSlotRef.current.getBoundingClientRect();
        if (r.width > 0 && r.height > 0) {
          setSelectCoords({ top: r.top, left: r.left, width: r.width, height: r.height });
        }
      }
    };
    syncSlot();
    window.addEventListener('resize', syncSlot);
    window.addEventListener('scroll', syncSlot, true);
    return () => {
      window.removeEventListener('resize', syncSlot);
      window.removeEventListener('scroll', syncSlot, true);
    };
  }, [currentCaseId, cases.length]);

  const handleDeleteCase = async () => {
    if (!currentCaseId || isDeletingCase) return;
    const confirmMsg = `Are you sure you want to permanently delete case "${currentCaseId}"?\n\nThis will remove all staged files, database tables, and audit logs.`;
    if (!window.confirm(confirmMsg)) return;

    setIsDeletingCase(true);
    try {
      if (onDeleteCase) {
        await onDeleteCase(currentCaseId);
      } else {
        await apiClient.deleteCase(currentCaseId);
        onRefresh();
      }
    } catch (err: any) {
      console.error('Failed to delete case:', err);
      alert(`Failed to delete case: ${err?.message || err}`);
    } finally {
      setIsDeletingCase(false);
    }
  };

  // Deduplicate cases by case_id / case_path so 1 case never shows up 3 times
  const uniqueCases = React.useMemo(() => {
    const seen = new Set<string>();
    return cases.filter((c) => {
      const key = (c.case_path || c.case_id).toLowerCase();
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }, [cases]);

  return (
    <header className="h-12 bg-panel border-b border-line2 px-2.5 flex items-center gap-1.5 select-none z-50 w-full min-w-0 shrink-0">
      {/* Brand */}
      <div className="flex items-center gap-2 pr-2.5 mr-1 border-r border-line2 shrink-0" title="Windows Forensic Toolkit (WFT)">
        <div className="w-7 h-7 rounded-[9px] bg-gradient-to-br from-indigo-500 to-indigo-700 flex items-center justify-center shadow-sm shrink-0">
          <span className="text-white font-black text-[11px] leading-none tracking-tight">W</span>
        </div>
        <div className="leading-none hidden md:block">
          <div className="text-[12px] font-bold text-ink tracking-tight whitespace-nowrap">
            Windows Forensic Toolkit
          </div>
          <div className="text-[8.5px] font-mono text-dim tracking-[0.22em] uppercase mt-0.5">
            Examine Console
          </div>
        </div>
      </div>

      {/* Case selector */}
      <div className="flex items-center gap-1 shrink-0 min-w-0">
        <div ref={selectSlotRef} className="relative w-[220px] h-8 shrink-0" />
        {typeof document !== 'undefined' &&
          createPortal(
            <div
              style={{
                position: 'fixed',
                top: selectCoords.top,
                left: selectCoords.left,
                width: selectCoords.width,
                height: selectCoords.height,
                zIndex: 55,
              }}
              className="font-sans select-none"
            >
              <HardDrive className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-dim pointer-events-none" />
              <select
                aria-label="Active Evidence Case"
                value={currentCaseId}
                onChange={(e) => onSelectCase(e.target.value)}
                className="w-full h-full bg-inset border border-line2 hover:border-line focus:border-accent text-ink text-xs rounded-lg pr-6 py-1 focus:outline-none focus:ring-2 focus:ring-accent/25 font-mono transition-colors truncate cursor-pointer"
                style={{ paddingLeft: 28 }}
              >
                {uniqueCases.length === 0 ? (
                  <option value="">No Cases</option>
                ) : (
                  uniqueCases.map((c) => (
                    <option key={c.case_id} value={c.case_id}>
                      {c.case_id} ({c.total_artifact_rows.toLocaleString()} rows)
                    </option>
                  ))
                )}
              </select>
            </div>,
            document.body
          )}

        {currentCaseId && (
          <button
            onClick={handleDeleteCase}
            disabled={isDeletingCase}
            className={`h-8 w-8 inline-flex items-center justify-center rounded-lg text-dim hover:text-rose-500 hover:bg-rose-500/10 transition-colors cursor-pointer shrink-0 ${
              isDeletingCase ? 'opacity-50 cursor-not-allowed animate-pulse' : ''
            }`}
            title={`Permanently Delete Case "${currentCaseId}"`}
            aria-label={`Delete Case ${currentCaseId}`}
          >
            <Trash2 className="w-3.5 h-3.5" />
          </button>
        )}
      </div>

      {/* Primary actions */}
      <div className="flex items-center gap-1 shrink-0">
        <div className="w-px h-5 bg-line2 mx-1" />
        <button
          onClick={onOpenNewCaseModal}
          className="h-8 flex items-center gap-1.5 px-3 bg-btn hover:bg-btnh text-white text-xs font-semibold rounded-lg shadow-xs transition-colors cursor-pointer shrink-0"
          title="Create New Case / Process Evidence"
        >
          <PlusCircle className="w-3.5 h-3.5" />
          <span>Process</span>
        </button>

        <button onClick={onOpenKeywordManager} className={GHOST_BTN} title="Manage Case Keyword Lists & IOCs">
          <Hash className="w-3.5 h-3.5 text-accent" />
          <span className="hidden lg:inline">Keywords</span>
        </button>

        <button onClick={onOpenToolPaths} className={GHOST_BTN} title="Configure External Tool Paths & Environment">
          <Settings className="w-3.5 h-3.5" />
          <span className="hidden lg:inline">Tool Paths</span>
        </button>

        <button
          onClick={onRefresh}
          className={`h-8 w-8 inline-flex items-center justify-center rounded-lg text-dim hover:text-ink hover:bg-panel2 transition-colors cursor-pointer shrink-0 ${
            isRefreshing ? 'animate-spin text-accent' : ''
          }`}
          title="Refresh Case Data"
        >
          <RefreshCw className="w-3.5 h-3.5" />
        </button>
      </div>

      {/* Right controls */}
      <div className="shrink-0 ml-auto flex items-center gap-1">
        {currentCaseId && onOpenConnections && (
          <button type="button" onClick={onOpenConnections} className={GHOST_BTN} title="Open Cross-Artifact Entity Connections Graph">
            <Network className="w-3.5 h-3.5 shrink-0" />
            <span className="hidden xl:inline">Connections</span>
          </button>
        )}

        <div className="w-px h-5 bg-line2 mx-1 hidden xl:block" />

        {currentCaseId && onExportCsv && (
          <button
            type="button"
            onClick={onExportCsv}
            data-testid="topnav-export-csv-btn"
            className={GHOST_BTN}
            title="Export Active Evidence Table to CSV"
          >
            <Download className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
            <span className="hidden xl:inline">Export CSV</span>
          </button>
        )}

        {currentCaseId && onExportHtmlReport && (
          <button
            type="button"
            onClick={onExportHtmlReport}
            data-testid="topnav-export-html-btn"
            className={GHOST_BTN}
            title="Export Standalone HTML Forensic Case Report"
          >
            <FileCode className="w-3.5 h-3.5 text-accent shrink-0" />
            <span className="hidden xl:inline">Export HTML</span>
          </button>
        )}

        <div className="w-px h-5 bg-line2 mx-1" />

        <button
          onClick={() => onChangeTab(activeTab === 'process' ? 'artifacts' : 'process')}
          className={`h-8 px-2.5 rounded-lg inline-flex items-center gap-1.5 text-xs font-semibold transition-colors cursor-pointer shrink-0 border ${
            activeTab === 'process'
              ? 'bg-sel text-accent border-transparent'
              : 'border-transparent text-dim hover:text-ink hover:bg-panel2'
          }`}
          title={isProcessingRunning ? 'Pipeline Running — Click to View Live Execution Logs' : 'View Pipeline Execution Logs'}
        >
          <Terminal className="w-3.5 h-3.5 shrink-0" />
          <span className="hidden xl:inline">Logs</span>
          {isProcessingRunning && (
            <span
              className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse shrink-0"
              title="Processing in progress"
            />
          )}
        </button>

        <button
          onClick={() => setDisplayTz(displayTz === 'ist' ? 'utc' : 'ist')}
          data-testid="topnav-tz-toggle"
          className={`${GHOST_BTN} !px-2`}
          title={
            displayTz === 'ist'
              ? 'Artifact timestamps displayed in IST (UTC+05:30). Click to switch back to raw UTC.'
              : 'Artifact timestamps displayed in raw UTC (evidence values). Click to display in IST (UTC+05:30).'
          }
          aria-label={`Display timestamps in ${displayTz === 'ist' ? 'UTC' : 'IST'}`}
        >
          <Globe className="w-3.5 h-3.5 text-accent shrink-0" />
          <span className="font-mono">{displayTz.toUpperCase()}</span>
        </button>

        <button
          onClick={onToggleTheme}
          className={`${GHOST_BTN} ${ICON_BTN}`}
          title={`Switch to ${theme === 'light' ? 'Dark' : 'Light'} theme`}
          aria-label={`Switch to ${theme === 'light' ? 'Dark' : 'Light'} theme`}
        >
          {theme === 'light' ? (
            <Sun className="w-3.5 h-3.5 text-amber-500 shrink-0" />
          ) : (
            <Moon className="w-3.5 h-3.5 text-indigo-300 shrink-0" />
          )}
        </button>
      </div>
    </header>
  );
};
