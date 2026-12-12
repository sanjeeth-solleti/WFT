import React, { useState, useEffect, useMemo, useCallback, useRef } from 'react';
import {
  Database,
  Search,
  Download,
  RefreshCw,
  Globe,
  Mail,
  Phone,
  CreditCard,
  Link2,
  Cpu,
  FileText,
  BarChart3,
  ListFilter,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Copy,
  Check,
  Sparkles,
} from 'lucide-react';
import { apiClient, TableDataResponse } from '../api/client';
import { useResizable, ResizeHandle } from './ResizeHandle';
import {
  ColumnFilterPopover,
  ColumnFilterButton,
  buildDistinctItems,
  applyLocalColumnFilters,
} from './ColumnFilterPopover';

interface BulkExtractorWorkbenchProps {
  caseId: string;
  globalSearch?: string;
  onInspectEntity?: (entityValue: string) => void;
}

type BulkMode = 'features' | 'histograms' | 'carved';

const SCANNER_LABELS: Record<string, { label: string; color: string }> = {
  email: {
    label: 'Email Addresses',
    color: 'bg-sky-100 text-sky-800 dark:bg-sky-950/60 dark:text-sky-300 border-sky-300 dark:border-sky-800',
  },
  domain: {
    label: 'Domains & Hosts',
    color: 'bg-indigo-100 text-indigo-800 dark:bg-indigo-950/60 dark:text-indigo-300 border-indigo-300 dark:border-indigo-800',
  },
  email_domain: {
    label: 'Email Domains',
    color: 'bg-indigo-100 text-indigo-800 dark:bg-indigo-950/60 dark:text-indigo-300 border-indigo-300 dark:border-indigo-800',
  },
  url: {
    label: 'URLs & Web Links',
    color: 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300 border-emerald-300 dark:border-emerald-800',
  },
  url_services: {
    label: 'URL Services',
    color: 'bg-teal-100 text-teal-800 dark:bg-teal-950/60 dark:text-teal-300 border-teal-300 dark:border-teal-800',
  },
  url_searches: {
    label: 'Search Engine Queries',
    color: 'bg-cyan-100 text-cyan-800 dark:bg-cyan-950/60 dark:text-cyan-300 border-cyan-300 dark:border-cyan-800',
  },
  ip: {
    label: 'IPv4 / Network Endpoints',
    color: 'bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300 border-amber-300 dark:border-amber-800',
  },
  telephone: {
    label: 'Telephone Numbers',
    color: 'bg-purple-100 text-purple-800 dark:bg-purple-950/60 dark:text-purple-300 border-purple-300 dark:border-purple-800',
  },
  ccn: {
    label: 'Payment Card Numbers (CCN)',
    color: 'bg-rose-100 text-rose-800 dark:bg-rose-950/60 dark:text-rose-300 border-rose-300 dark:border-rose-800',
  },
  ccn_track2: {
    label: 'Magnetic Track 2 Data',
    color: 'bg-rose-100 text-rose-800 dark:bg-rose-950/60 dark:text-rose-300 border-rose-300 dark:border-rose-800',
  },
  winpe: {
    label: 'Windows PE Headers',
    color: 'bg-orange-100 text-orange-800 dark:bg-orange-950/60 dark:text-orange-300 border-orange-300 dark:border-orange-800',
  },
  winlnk: {
    label: 'Carved LNK Shortcuts',
    color: 'bg-blue-100 text-blue-800 dark:bg-blue-950/60 dark:text-blue-300 border-blue-300 dark:border-blue-800',
  },
  winprefetch: {
    label: 'Carved Prefetch Artifacts',
    color: 'bg-violet-100 text-violet-800 dark:bg-violet-950/60 dark:text-violet-300 border-violet-300 dark:border-violet-800',
  },
};

function getScannerIcon(scanner: string) {
  const sc = (scanner || '').toLowerCase();
  if (sc.includes('email')) return <Mail className="w-3.5 h-3.5 text-sky-500 shrink-0" />;
  if (sc.includes('domain') || sc === 'ip') return <Globe className="w-3.5 h-3.5 text-indigo-500 shrink-0" />;
  if (sc.includes('url')) return <Link2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />;
  if (sc.includes('telephone')) return <Phone className="w-3.5 h-3.5 text-purple-500 shrink-0" />;
  if (sc.includes('ccn')) return <CreditCard className="w-3.5 h-3.5 text-rose-500 shrink-0" />;
  if (sc.includes('win')) return <Cpu className="w-3.5 h-3.5 text-amber-500 shrink-0" />;
  return <FileText className="w-3.5 h-3.5 text-slate-400 shrink-0" />;
}

export const BulkExtractorWorkbench: React.FC<BulkExtractorWorkbenchProps> = ({
  caseId,
  globalSearch = '',
  onInspectEntity,
}) => {
  const [mode, setMode] = useState<BulkMode>('features');
  const [featuresResp, setFeaturesResp] = useState<TableDataResponse | null>(null);
  const [histogramsResp, setHistogramsResp] = useState<TableDataResponse | null>(null);
  const [carvedResp, setCarvedResp] = useState<TableDataResponse | null>(null);
  const [scannerBreakdown, setScannerBreakdown] = useState<Array<[string, number]>>([]);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [selectedScanner, setSelectedScanner] = useState<string>('ALL');
  const [localSearch, setLocalSearch] = useState('');
  const [page, setPage] = useState(0);
  const [pageSize] = useState(200);
  const [selectedRow, setSelectedRow] = useState<Record<string, any> | null>(null);
  const [copiedFeature, setCopiedFeature] = useState(false);
  const [colFilters, setColFilters] = useState<Record<string, string[]>>({});
  const [activeFilterPopover, setActiveFilterPopover] = useState<{
    colKey: string;
    label: string;
    position: { top: number; left: number };
  } | null>(null);

  const openColFilter = useCallback((colKey: string, label: string, e: React.MouseEvent<HTMLButtonElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    setActiveFilterPopover({
      colKey,
      label,
      position: { top: rect.bottom + 6, left: rect.left },
    });
  }, []);

  const beColGetters = useMemo<Record<string, (r: Record<string, any>) => unknown>>(
    () => ({
      _row_id: (r) => r._row_id ?? '',
      scanner: (r) => r.scanner || r.feature_type || '',
      offset_str: (r) => r.offset_str || r.byte_offset || '',
      feature: (r) => r.feature || r.feature_value || r.key || '',
      context: (r) => r.context || '',
      source_file: (r) => r.source_file || '',
      count: (r) => r.count ?? r.frequency ?? 0,
    }),
    []
  );

  const containerRef = useRef<HTMLDivElement | null>(null);
  const fetchGeneration = useRef(0);
  const leftPanel = useResizable({
    storageKey: 'wft_bulk_extractor_left_w',
    initialWidth: 260,
    minWidth: 190,
    maxWidth: 480,
    direction: 'left',
    containerRef,
  });

  const activeTableName =
    mode === 'features'
      ? 'parsed_bulk_extractor_features'
      : mode === 'histograms'
        ? 'parsed_bulk_extractor_histograms'
        : 'parsed_bulk_extractor_carved_files';

  const effectiveSearch = useMemo(() => {
    const parts = [globalSearch.trim(), localSearch.trim()].filter(Boolean);
    return parts.join(' ');
  }, [globalSearch, localSearch]);

  const fetchData = useCallback(async () => {
    if (!caseId) return;
    const generation = ++fetchGeneration.current;
    setIsLoading(true);
    setError(null);
    try {
      const colFilters: Record<string, unknown[]> = {};
      if (selectedScanner !== 'ALL') colFilters.scanner = [selectedScanner];
      const activeFilters = Object.keys(colFilters).length > 0 ? colFilters : undefined;
      const [featRes, histRes, carvedRes, scannerValues] = await Promise.all([
        apiClient.getTableData(caseId, 'parsed_bulk_extractor_features', {
          limit: mode === 'features' ? pageSize : 1,
          offset: mode === 'features' ? page * pageSize : 0,
          search: mode === 'features' && effectiveSearch ? effectiveSearch : undefined,
          column_filters: mode === 'features' ? activeFilters : undefined,
        }),
        apiClient.getTableData(caseId, 'parsed_bulk_extractor_histograms', {
          limit: mode === 'histograms' ? pageSize : 1,
          offset: mode === 'histograms' ? page * pageSize : 0,
          search: mode === 'histograms' && effectiveSearch ? effectiveSearch : undefined,
          column_filters: mode === 'histograms' ? activeFilters : undefined,
          sort_col: 'count',
          sort_dir: 'DESC',
        }),
        apiClient.getTableData(caseId, 'parsed_bulk_extractor_carved_files', {
          limit: mode === 'carved' ? pageSize : 1,
          offset: mode === 'carved' ? page * pageSize : 0,
          search: mode === 'carved' && effectiveSearch ? effectiveSearch : undefined,
          column_filters: mode === 'carved' ? activeFilters : undefined,
        }),
        apiClient.getDistinctColumnValues(caseId, activeTableName, 'scanner'),
      ]);
      if (generation !== fetchGeneration.current) return;
      setFeaturesResp(featRes);
      setHistogramsResp(histRes);
      setCarvedResp(carvedRes);
      setScannerBreakdown(
        scannerValues
          .map((item) => [String(item.value || 'unknown').toLowerCase(), Number(item.count)] as [string, number])
          .sort((a, b) => b[1] - a[1])
      );
    } catch (err: any) {
      if (generation === fetchGeneration.current) {
        setError(err?.message || 'Failed to load Bulk Extractor output');
      }
    } finally {
      if (generation === fetchGeneration.current) setIsLoading(false);
    }
  }, [caseId, mode, page, pageSize, effectiveSearch, selectedScanner, activeTableName]);

  useEffect(() => {
    setPage(0);
    setSelectedRow(null);
  }, [caseId, mode, selectedScanner, effectiveSearch]);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  const activeResp = mode === 'features' ? featuresResp : mode === 'histograms' ? histogramsResp : carvedResp;
  const rows = activeResp?.rows || [];
  const totalCount = activeResp?.filtered_count ?? activeResp?.total_count ?? 0;
  const totalFeaturesCount = featuresResp?.total_count || 0;
  const totalHistogramsCount = histogramsResp?.total_count || 0;
  const totalCarvedCount = carvedResp?.total_count || 0;

  const handleExportCsv = () => {
    if (!caseId) return;
    const url = apiClient.getTableExportCsvUrl(
      caseId,
      activeTableName,
      effectiveSearch || undefined
    );
    const a = document.createElement('a');
    a.href = url;
    a.download = `${caseId}_${activeTableName}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  };

  const handleCopyFeature = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedFeature(true);
      window.setTimeout(() => setCopiedFeature(false), 1500);
    } catch {
      // ignore
    }
  };

  const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));

  return (
    <div
      ref={containerRef}
      data-testid="bulk-extractor-workbench"
      className="flex-1 flex h-full overflow-hidden bg-app text-ink font-sans select-none"
    >
      {/* Left Scanner Sidebar */}
      <aside
        style={{ width: `${leftPanel.width}px` }}
        className="bg-panel border-r border-line flex flex-col h-full shrink-0"
      >
        <div className="p-3 border-b border-line space-y-2.5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-accent" />
              <span className="text-xs font-bold uppercase tracking-wider">Bulk Extractor</span>
            </div>
            <button
              type="button"
              onClick={fetchData}
              className="p-1 rounded hover:bg-inset dark:hover:bg-panel2 text-dim hover:text-ink cursor-pointer"
              title="Refresh Bulk Extractor tables"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin text-accent' : ''}`} />
            </button>
          </div>

          {/* Mode Toggle: Features vs Histograms */}
          <div className="grid grid-cols-2 gap-1 p-1 rounded bg-app border border-line">
            <button
              type="button"
              data-testid="be-tab-features"
              onClick={() => setMode('features')}
              className={`px-2 py-1.5 rounded text-[11px] font-bold flex items-center justify-center gap-1 transition-colors cursor-pointer ${
                mode === 'features'
                  ? 'bg-btn text-white shadow-2xs'
                  : 'text-dim dark:text-dim hover:text-ink'
              }`}
            >
              <Database className="w-3 h-3" />
              <span>Features ({totalFeaturesCount.toLocaleString()})</span>
            </button>
            <button
              type="button"
              data-testid="be-tab-histograms"
              onClick={() => setMode('histograms')}
              className={`px-2 py-1.5 rounded text-[11px] font-bold flex items-center justify-center gap-1 transition-colors cursor-pointer ${
                mode === 'histograms'
                  ? 'bg-btn text-white shadow-2xs'
                  : 'text-dim dark:text-dim hover:text-ink'
              }`}
            >
              <BarChart3 className="w-3 h-3" />
              <span>Histograms ({totalHistogramsCount.toLocaleString()})</span>
            </button>
          </div>
        </div>

        {/* Scanner Filter List */}
        <div className="px-3 py-2 text-[10px] font-bold uppercase tracking-wider text-slate-400 dark:text-dim border-b border-line2 flex items-center justify-between">
          <span>Feature Scanners</span>
          <ListFilter className="w-3 h-3" />
        </div>
        <div className="flex-1 overflow-y-auto p-2 space-y-1">
          <button
            type="button"
            onClick={() => setSelectedScanner('ALL')}
            className={`w-full flex items-center justify-between px-2.5 py-2 rounded text-xs transition-colors cursor-pointer border ${
              selectedScanner === 'ALL'
                ? 'bg-sel text-ink font-bold border-accent'
                : 'text-ink dark:text-ink/80 hover:bg-inset dark:hover:bg-panel2 border-transparent'
            }`}
          >
            <span className="truncate">All Scanners</span>
            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white dark:bg-app border border-line">
              {totalCount.toLocaleString()}
            </span>
          </button>

          {scannerBreakdown.map(([sc, cnt]) => {
            const meta = SCANNER_LABELS[sc];
            const isSelected = selectedScanner === sc;
            return (
              <button
                key={sc}
                type="button"
                onClick={() => setSelectedScanner(isSelected ? 'ALL' : sc)}
                className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded text-xs transition-colors cursor-pointer border ${
                  isSelected
                    ? 'bg-sel text-ink font-bold border-accent'
                    : 'text-ink dark:text-ink/80 hover:bg-inset dark:hover:bg-panel2 border-transparent'
                }`}
              >
                <div className="flex items-center gap-2 min-w-0 pr-1">
                  {getScannerIcon(sc)}
                  <div className="flex flex-col text-left min-w-0">
                    <span className="truncate font-mono text-[11px] font-semibold">{sc}</span>
                    {meta && (
                      <span className="text-[10px] text-dim dark:text-dim truncate">
                        {meta.label}
                      </span>
                    )}
                  </div>
                </div>
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-inset dark:bg-app border border-line shrink-0">
                  {cnt.toLocaleString()}
                </span>
              </button>
            );
          })}
        </div>
      </aside>

      <ResizeHandle
        orientation="vertical"
        onMouseDown={leftPanel.handleMouseDown}
        onDoubleClick={leftPanel.resetWidth}
        isDragging={leftPanel.isDragging}
      />

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col h-full min-w-0 overflow-hidden">
        {/* Toolbar */}
        <div className="h-12 bg-panel border-b border-line px-4 flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <span className="text-xs font-bold text-ink truncate">
              {mode === 'features'
                ? 'Bulk Extractor Carved Features & Contexts'
                : 'Bulk Extractor Aggregated Feature Histograms'}
            </span>
            {selectedScanner !== 'ALL' && (
              <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-sel text-accent border border-accent/40">
                scanner: {selectedScanner}
              </span>
            )}
            <span className="text-xs font-mono text-dim dark:text-dim">
              ({totalCount.toLocaleString()} records)
            </span>
          </div>

          <div className="flex items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2" />
              <input
                type="text"
                value={localSearch}
                onChange={(e) => setLocalSearch(e.target.value)}
                placeholder="Filter features, offsets, contexts..."
                className="w-64 pl-8 pr-3 py-1 bg-inset border border-line rounded text-xs font-mono text-ink focus:outline-none focus:border-accent"
              />
            </div>

            <button
              type="button"
              onClick={handleExportCsv}
              className="flex items-center gap-1.5 px-2.5 py-1 bg-white hover:bg-panel2 dark:bg-app dark:hover:bg-panel2 border border-line rounded text-xs font-semibold text-ink dark:text-ink cursor-pointer"
              title="Export current Bulk Extractor table to CSV"
            >
              <Download className="w-3.5 h-3.5 text-accent" />
              <span>Export CSV</span>
            </button>
          </div>
        </div>

        {/* Table & Inspector Split */}
        <div className="flex-1 flex overflow-hidden min-h-0">
          <div className="flex-1 flex flex-col overflow-hidden min-w-0">
            <div className="flex-1 overflow-auto bg-panel">
              {error ? (
                <div className="p-8 text-center text-xs text-rose-600 dark:text-rose-400 font-mono">
                  {error}
                </div>
              ) : rows.length === 0 ? (
                <div className="p-12 text-center space-y-2">
                  <div className="text-sm font-bold text-dim dark:text-ink/80">
                    {isLoading
                      ? 'Loading Bulk Extractor records...'
                      : 'No Bulk Extractor output records found for this filter'}
                  </div>
                  <p className="text-xs text-dim dark:text-dim max-w-md mx-auto">
                    Enable Bulk Extractor in Process Evidence (Step 3: Recovery, Carving & Bulk Extractor) to scan disk images or folders for carved URLs, emails, domains, IPs, telephones, and headers.
                  </p>
                </div>
              ) : mode === 'features' ? (
                <table className="w-full text-left text-xs border-collapse select-text">
                  <thead className="sticky top-0 bg-inset text-[11px] font-mono uppercase text-dim dark:text-dim border-b border-line select-none">
                    <tr>
                      {[
                        { key: '_row_id', label: '#', cls: 'py-2 px-3 w-16' },
                        { key: 'scanner', label: 'Scanner', cls: 'py-2 px-3 w-36' },
                        { key: 'offset_str', label: 'Byte Offset', cls: 'py-2 px-3 w-40' },
                        { key: 'feature', label: 'Extracted Feature / IOC', cls: 'py-2 px-3' },
                        { key: 'context', label: 'Flanking Context', cls: 'py-2 px-3' },
                        { key: 'source_file', label: 'Source File', cls: 'py-2 px-3 w-36' },
                      ].map((col) => (
                        <th key={col.key} className={col.cls}>
                          <div className="flex items-center justify-between gap-1">
                            <span className="truncate">{col.label}</span>
                            <ColumnFilterButton
                              columnKey={col.key}
                              label={col.label}
                              isActive={Boolean(colFilters[col.key]?.length)}
                              onOpen={(k, e) => openColFilter(k, col.label, e)}
                            />
                          </div>
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line font-mono">
                    {applyLocalColumnFilters(rows, colFilters, beColGetters).map((r: Record<string, any>, idx: number) => {
                      const rowId = Number(r._row_id ?? idx + 1 + page * pageSize);
                      const sc = String(r.scanner || r.feature_type || '');
                      const feat = String(r.feature || r.feature_value || '');
                      const ctx = String(r.context || '');
                      const offset = String(r.offset_str || r.byte_offset || '');
                      const src = String(r.source_file || '');
                      const isSel = selectedRow === r;
                      const badge = SCANNER_LABELS[sc.toLowerCase()];

                      return (
                        <tr
                          key={`${rowId}-${idx}`}
                          onClick={() => setSelectedRow(r)}
                          className={`cursor-pointer transition-colors ${
                            isSel
                              ? 'bg-sel/60'
                              : 'hover:bg-panel2/40'
                          }`}
                        >
                          <td className="py-1.5 px-3 text-slate-400">{rowId}</td>
                          <td className="py-1.5 px-3">
                            <span
                              className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold border ${
                                badge?.color ||
                                'bg-inset text-ink border-line'
                              }`}
                            >
                              {sc}
                            </span>
                          </td>
                          <td className="py-1.5 px-3 text-dim dark:text-dim truncate max-w-[160px]" title={offset}>
                            {offset}
                          </td>
                          <td className="py-1.5 px-3 font-semibold text-ink break-all max-w-md">
                            <div className="flex items-center justify-between gap-2">
                              <span className="truncate" title={feat}>
                                {feat}
                              </span>
                              {onInspectEntity && feat && (
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onInspectEntity(feat);
                                  }}
                                  className="text-[10px] text-accent hover:underline shrink-0 flex items-center gap-0.5 cursor-pointer"
                                  title="Pivot in Entity Connections Drawer"
                                >
                                  <ExternalLink className="w-3 h-3" />
                                </button>
                              )}
                            </div>
                          </td>
                          <td className="py-1.5 px-3 text-dim dark:text-ink/80 truncate max-w-md" title={ctx}>
                            {ctx}
                          </td>
                          <td className="py-1.5 px-3 text-dim truncate max-w-[140px]" title={src}>
                            {src}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              ) : (
                <table className="w-full text-left text-xs border-collapse select-text">
                  <thead className="sticky top-0 bg-inset text-[11px] font-mono uppercase text-dim dark:text-dim border-b border-line select-none">
                    <tr>
                      {[
                        { key: '_row_id', label: '#', cls: 'py-2 px-3 w-16' },
                        { key: 'scanner', label: 'Scanner', cls: 'py-2 px-3 w-40' },
                        { key: 'count', label: 'Hit Count', cls: 'py-2 px-3 w-32 text-right' },
                        { key: 'feature', label: 'Aggregated Feature / IOC', cls: 'py-2 px-3' },
                        { key: 'source_file', label: 'Histogram File', cls: 'py-2 px-3 w-44' },
                      ].map((col) => (
                        <th key={col.key} className={col.cls}>
                          <div className="flex items-center justify-between gap-1">
                            <span className="truncate">{col.label}</span>
                            <ColumnFilterButton
                              columnKey={col.key}
                              label={col.label}
                              isActive={Boolean(colFilters[col.key]?.length)}
                              onOpen={(k, e) => openColFilter(k, col.label, e)}
                            />
                          </div>
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line font-mono">
                    {applyLocalColumnFilters(rows, colFilters, beColGetters).map((r: Record<string, any>, idx: number) => {
                      const rowId = Number(r._row_id ?? idx + 1 + page * pageSize);
                      const sc = String(r.scanner || '');
                      const cnt = Number(r.count ?? r.frequency ?? 0);
                      const feat = String(r.feature || r.key || '');
                      const src = String(r.source_file || '');
                      const isSel = selectedRow === r;
                      const badge = SCANNER_LABELS[sc.toLowerCase()];

                      return (
                        <tr
                          key={`${rowId}-${idx}`}
                          onClick={() => setSelectedRow(r)}
                          className={`cursor-pointer transition-colors ${
                            isSel
                              ? 'bg-sel/60'
                              : 'hover:bg-panel2/40'
                          }`}
                        >
                          <td className="py-1.5 px-3 text-slate-400">{rowId}</td>
                          <td className="py-1.5 px-3">
                            <span
                              className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold border ${
                                badge?.color ||
                                'bg-inset text-ink border-line'
                              }`}
                            >
                              {sc}
                            </span>
                          </td>
                          <td className="py-1.5 px-3 text-right font-bold text-accent">
                            {cnt.toLocaleString()}
                          </td>
                          <td className="py-1.5 px-3 font-semibold text-ink break-all">
                            <div className="flex items-center justify-between gap-2">
                              <span className="truncate" title={feat}>
                                {feat}
                              </span>
                              {onInspectEntity && feat && (
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onInspectEntity(feat);
                                  }}
                                  className="text-[10px] text-accent hover:underline shrink-0 flex items-center gap-0.5 cursor-pointer"
                                  title="Pivot in Entity Connections Drawer"
                                >
                                  <ExternalLink className="w-3 h-3" />
                                </button>
                              )}
                            </div>
                          </td>
                          <td className="py-1.5 px-3 text-dim truncate" title={src}>
                            {src}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>

            {/* Pagination Footer */}
            <div className="h-9 bg-inset border-t border-line px-4 flex items-center justify-between text-xs font-mono text-dim shrink-0">
              <span>
                Showing {rows.length > 0 ? page * pageSize + 1 : 0}–
                {Math.min(totalCount, page * pageSize + rows.length)} of {totalCount.toLocaleString()}
              </span>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={page <= 0}
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                  className="p-1 rounded border border-line disabled:opacity-40 hover:bg-panel cursor-pointer"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                </button>
                <span>
                  Page {page + 1} / {totalPages}
                </span>
                <button
                  type="button"
                  disabled={page + 1 >= totalPages}
                  onClick={() => setPage((p) => p + 1)}
                  className="p-1 rounded border border-line disabled:opacity-40 hover:bg-panel cursor-pointer"
                >
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          </div>

          {/* Right Context Detail Inspector */}
          {selectedRow && (
            <div className="w-80 bg-panel border-l border-line p-4 flex flex-col gap-3 overflow-y-auto shrink-0 select-text">
              <div className="flex items-center justify-between pb-2 border-b border-line">
                <span className="text-xs font-bold uppercase tracking-wider text-ink dark:text-ink">
                  Feature Inspector
                </span>
                <button
                  type="button"
                  onClick={() =>
                    handleCopyFeature(String(selectedRow.feature || selectedRow.feature_value || ''))
                  }
                  className="flex items-center gap-1 px-2 py-0.5 rounded bg-inset dark:bg-app border border-line text-[11px] font-mono cursor-pointer"
                >
                  {copiedFeature ? (
                    <>
                      <Check className="w-3 h-3 text-emerald-500" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>

              <div className="space-y-2 text-xs font-mono">
                <div>
                  <span className="text-[10px] uppercase text-slate-400 block">Scanner</span>
                  <span className="font-bold text-accent">
                    {String(selectedRow.scanner || selectedRow.feature_type || '')}
                  </span>
                </div>

                {selectedRow.offset_str && (
                  <div>
                    <span className="text-[10px] uppercase text-slate-400 block">Forensic Offset / Path</span>
                    <span className="break-all text-ink dark:text-ink/80">
                      {String(selectedRow.offset_str)}
                    </span>
                  </div>
                )}

                {selectedRow.count !== undefined && (
                  <div>
                    <span className="text-[10px] uppercase text-slate-400 block">Occurrences</span>
                    <span className="font-bold text-ink dark:text-ink">
                      {Number(selectedRow.count).toLocaleString()}
                    </span>
                  </div>
                )}

                <div>
                  <span className="text-[10px] uppercase text-slate-400 block">Extracted Feature</span>
                  <div className="mt-1 p-2 rounded bg-inset border border-line break-all font-semibold">
                    {String(selectedRow.feature || selectedRow.feature_value || '')}
                  </div>
                </div>

                {selectedRow.context && (
                  <div>
                    <span className="text-[10px] uppercase text-slate-400 block">Flanking Context Window</span>
                    <div className="mt-1 p-2 rounded bg-inset border border-line break-all whitespace-pre-wrap text-[11px]">
                      {String(selectedRow.context)}
                    </div>
                  </div>
                )}

                {selectedRow.source_file && (
                  <div>
                    <span className="text-[10px] uppercase text-slate-400 block">Source Output File</span>
                    <span className="text-dim dark:text-dim">
                      {String(selectedRow.source_file)}
                    </span>
                  </div>
                )}

                {onInspectEntity && (selectedRow.feature || selectedRow.feature_value) && (
                  <button
                    type="button"
                    onClick={() =>
                      onInspectEntity(String(selectedRow.feature || selectedRow.feature_value))
                    }
                    className="w-full mt-2 py-1.5 px-3 rounded bg-btn hover:bg-btnh text-white text-xs font-sans font-semibold flex items-center justify-center gap-1.5 cursor-pointer"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                    <span>Pivot Entity Connections</span>
                  </button>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {activeFilterPopover && (
        <ColumnFilterPopover
          columnName={activeFilterPopover.colKey}
          displayLabel={activeFilterPopover.label}
          localItems={buildDistinctItems(rows, beColGetters[activeFilterPopover.colKey] || (() => ''))}
          currentFilterValues={colFilters[activeFilterPopover.colKey]}
          onApplyFilter={(col, vals) =>
            setColFilters((prev) => ({ ...prev, [col]: vals.map((v) => String(v ?? '')) }))
          }
          onClearFilter={(col) =>
            setColFilters((prev) => {
              const next = { ...prev };
              delete next[col];
              return next;
            })
          }
          onClose={() => setActiveFilterPopover(null)}
          position={activeFilterPopover.position}
        />
      )}
    </div>
  );
};
