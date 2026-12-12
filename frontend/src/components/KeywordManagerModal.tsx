import React, { useState, useEffect, useRef } from 'react';
import {
  Search,
  Upload,
  Plus,
  Trash2,
  X,
  FileText,
  AlertCircle,
  CheckCircle2,
  RefreshCw,
  Hash,
  FileSpreadsheet,
  Loader2,
  Filter,
  Play,
} from 'lucide-react';
import { apiClient, CaseKeyword } from '../api/client';
import {
  ColumnFilterPopover,
  ColumnFilterButton,
  buildDistinctItems,
  applyLocalColumnFilters,
} from './ColumnFilterPopover';

export interface StagedKeywordItem {
  keyword_id: string;
  keyword: string;
  is_regex: boolean;
  case_sensitive?: boolean;
  category?: string;
  source_file?: string;
  hit_count: number;
  created_at: string;
}

interface KeywordManagerProps {
  caseId: string;
  isOpen?: boolean;
  onClose?: () => void;
  isModal?: boolean;
  onKeywordsUpdated?: () => void;
  selectedKeywordFilters?: string[];
  onToggleKeywordFilter?: (keyword: string) => void;
  localStagingMode?: boolean;
  stagedKeywords?: StagedKeywordItem[];
  onStagedKeywordsChange?: (keywords: StagedKeywordItem[]) => void;
}

export const KeywordManager: React.FC<KeywordManagerProps> = ({
  caseId,
  isOpen = true,
  onClose,
  isModal = true,
  onKeywordsUpdated,
  selectedKeywordFilters = [],
  onToggleKeywordFilter,
  localStagingMode = false,
  stagedKeywords = [],
  onStagedKeywordsChange,
}) => {
  const [keywords, setKeywords] = useState<CaseKeyword[]>([]);
  const [kwColFilters, setKwColFilters] = useState<Record<string, string[]>>({});
  const [activeKwColFilter, setActiveKwColFilter] = useState<{
    colKey: string;
    label: string;
    position: { top: number; left: number };
  } | null>(null);
  const openKwColFilter = (colKey: string, label: string, e: React.MouseEvent<HTMLButtonElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    setActiveKwColFilter({ colKey, label, position: { top: rect.bottom + 6, left: rect.left } });
  };
  const kwColGetters: Record<string, (k: CaseKeyword | StagedKeywordItem) => unknown> = {
    keyword: (k) => k.keyword || '',
    type: (k) => (k.is_regex ? 'REGEX' : 'EXACT'),
    source_file: (k) => k.source_file || 'manual',
    hit_count: (k) => k.hit_count ?? 0,
  };
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [isUploading, setIsUploading] = useState<boolean>(false);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  // Manual Add Form State
  const [newKeyword, setNewKeyword] = useState<string>('');
  const [isRegex, setIsRegex] = useState<boolean>(false);
  const [caseSensitive, setCaseSensitive] = useState<boolean>(false);
  const [isAdding, setIsAdding] = useState<boolean>(false);

  // Search filter for keywords table
  const [tableSearch, setTableSearch] = useState<string>('');
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);

  const activeList: CaseKeyword[] = localStagingMode ? stagedKeywords : keywords;

  // Fetch keywords for the case (skipped completely in localStagingMode)
  const loadKeywords = async () => {
    if (localStagingMode || !caseId.trim()) return;
    setIsLoading(true);
    setError(null);
    try {
      const res = await apiClient.listKeywords(caseId);
      setKeywords(res.keywords || []);
    } catch (err) {
      console.warn('Failed to load keywords:', err);
      setKeywords([]);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    if (!localStagingMode && caseId.trim() && isOpen) {
      loadKeywords();
    }
  }, [caseId, isOpen, localStagingMode]);

  const handleRunKeywordScan = async () => {
    if (localStagingMode || !caseId.trim() || isScanning) return;
    setIsScanning(true);
    setError(null);
    setSuccessMessage(null);
    try {
      const res = await apiClient.scanKeywords(caseId);
      if (res?.keywords) {
        setKeywords(res.keywords);
      } else {
        await loadKeywords();
      }
      setSuccessMessage('Keyword scan completed across case evidence.');
      if (onKeywordsUpdated) onKeywordsUpdated();
      setTimeout(() => setSuccessMessage(null), 3000);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsScanning(false);
    }
  };

  // Handle Manual Add
  const handleAddKeyword = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const cleanKw = newKeyword.trim();
    if (!cleanKw) return;

    if (isRegex) {
      try {
        // Validate regex syntax prior to staging or sending
        new RegExp(cleanKw);
      } catch (regexErr: unknown) {
        setError(`Invalid regular expression syntax: ${regexErr instanceof Error ? regexErr.message : String(regexErr)}`);
        return;
      }
    }

    if (localStagingMode) {
      const current = stagedKeywords || [];
      const exists = current.some(
        (k) =>
          k.keyword === cleanKw &&
          Boolean(k.is_regex) === Boolean(isRegex) &&
          Boolean(k.case_sensitive) === Boolean(caseSensitive)
      );
      if (exists) {
        setError(`Keyword "${cleanKw}" is already staged.`);
        return;
      }
      const item: StagedKeywordItem = {
        keyword_id: `staged_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
        keyword: cleanKw,
        is_regex: isRegex,
        case_sensitive: caseSensitive,
        category: 'General',
        source_file: 'Pre-Run Staged',
        hit_count: 0,
        created_at: new Date().toISOString(),
      };
      onStagedKeywordsChange?.([...current, item]);
      setNewKeyword('');
      setError(null);
      setSuccessMessage(`Staged keyword "${cleanKw}" for case processing.`);
      setTimeout(() => setSuccessMessage(null), 3000);
      return;
    }

    if (!caseId.trim()) return;

    setIsAdding(true);
    setError(null);
    setSuccessMessage(null);
    try {
      const res = await apiClient.addKeywords(caseId, {
        keywords: [cleanKw],
        source_file: 'Manual',
        is_regex: isRegex,
        case_sensitive: caseSensitive,
      });
      setKeywords(res.keywords || []);
      setNewKeyword('');
      setSuccessMessage(`Added keyword "${cleanKw}" successfully.`);
      if (onKeywordsUpdated) onKeywordsUpdated();
      setTimeout(() => setSuccessMessage(null), 3000);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsAdding(false);
    }
  };

  // Handle File Upload
  const handleFileUpload = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const files = event.target.files;
    if (!files || files.length === 0) return;

    const file = files[0];
    setIsUploading(true);
    setError(null);
    setSuccessMessage(null);

    try {
      if (localStagingMode) {
        const rawText = await file.text();
        const isCsv = file.name.toLowerCase().endsWith('.csv');
        const rawTokens = isCsv ? rawText.split(/[\r\n,]+/) : rawText.split(/[\r\n]+/);
        const current = [...(stagedKeywords || [])];
        let addedCount = 0;
        const nowIso = new Date().toISOString();
        rawTokens.forEach((tok, idx) => {
          const clean = tok.trim().replace(/^["']|["']$/g, '').trim();
          if (!clean || clean.startsWith('#')) return;
          if (!current.some((k) => k.keyword === clean)) {
            current.push({
              keyword_id: `staged_file_${Date.now()}_${idx}`,
              keyword: clean,
              is_regex: false,
              case_sensitive: caseSensitive,
              category: 'General',
              source_file: file.name,
              hit_count: 0,
              created_at: nowIso,
            });
            addedCount += 1;
          }
        });
        onStagedKeywordsChange?.(current);
        setSuccessMessage(`Staged ${addedCount} keywords from ${file.name} for case processing.`);
        setTimeout(() => setSuccessMessage(null), 3500);
        return;
      }

      if (!caseId.trim()) return;
      const res = await apiClient.uploadKeywordsFile(caseId, file);
      setKeywords(res.keywords || []);
      setSuccessMessage(`Uploaded keywords from ${file.name} successfully.`);
      if (onKeywordsUpdated) onKeywordsUpdated();
      setTimeout(() => setSuccessMessage(null), 3500);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsUploading(false);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
  };

  // Handle Delete Specific Keyword
  const handleDeleteKeyword = async (keywordId: string, kwText: string) => {
    if (!keywordId) return;
    if (localStagingMode) {
      onStagedKeywordsChange?.((stagedKeywords || []).filter((k) => k.keyword_id !== keywordId));
      setSuccessMessage(`Removed staged keyword "${kwText}".`);
      setTimeout(() => setSuccessMessage(null), 2500);
      return;
    }
    if (!caseId.trim()) return;
    setDeletingId(keywordId);
    setError(null);
    try {
      await apiClient.deleteKeyword(caseId, keywordId);
      setKeywords((prev) => prev.filter((k) => k.keyword_id !== keywordId));
      setSuccessMessage(`Removed keyword "${kwText}".`);
      if (onKeywordsUpdated) onKeywordsUpdated();
      setTimeout(() => setSuccessMessage(null), 2500);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setDeletingId(null);
    }
  };

  // Filtered keywords for table
  const filteredKeywords = activeList.filter((k) => {
    if (!tableSearch.trim()) return true;
    const q = tableSearch.toLowerCase();
    return (
      k.keyword.toLowerCase().includes(q) ||
      (k.source_file && k.source_file.toLowerCase().includes(q))
    );
  });

  const totalHits = activeList.reduce((sum, k) => sum + (k.hit_count || 0), 0);

  const content = (
    <div className="flex flex-col h-full font-sans text-xs text-ink bg-panel">
      {/* Notifications / Errors */}
      {error && (
        <div className="mx-4 mt-3 p-2.5 rounded badge-status-error text-xs flex items-center justify-between">
          <div className="flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0 text-[#991b1b] dark:text-red-400" />
            <span>{error}</span>
          </div>
          <button onClick={() => setError(null)} className="p-0.5 hover:opacity-80 cursor-pointer">
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {successMessage && (
        <div className="mx-4 mt-3 p-2.5 rounded badge-status-success text-xs flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0 text-[#166534] dark:text-emerald-400" />
          <span>{successMessage}</span>
        </div>
      )}

      {/* Top Input & Upload Controls Card */}
      <div className="p-4 grid grid-cols-1 content-start auto-rows-max items-start md:grid-cols-2 gap-4 border-b border-line bg-app shrink-0">
        {/* Option 1: File Upload */}
        <div className="p-3.5 rounded border border-line bg-panel shadow-2xs flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 font-bold text-ink mb-1">
              <Upload className="w-4 h-4 text-accent" />
              <span className="text-sm">Import Keyword List</span>
            </div>
            <p className="text-[11.5px] text-dim dark:text-dim mb-3">
              Upload a newline-separated <code>.txt</code> or comma-separated <code>.csv</code> keyword/IOC file.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <input
              type="file"
              ref={fileInputRef}
              onChange={handleFileUpload}
              accept=".txt,.csv"
              className="hidden"
            />
            <button
              onClick={() => fileInputRef.current?.click()}
              disabled={isUploading}
              className="w-full flex items-center justify-center gap-2 py-2 px-3 rounded bg-white hover:bg-panel2 dark:bg-app dark:hover:bg-panel2 text-ink border border-line font-semibold text-xs shadow-2xs transition-colors disabled:opacity-50 cursor-pointer"
            >
              {isUploading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin text-accent" />
                  <span>Uploading & Scanning Case...</span>
                </>
              ) : (
                <>
                  <FileSpreadsheet className="w-4 h-4 text-accent" />
                  <span>Choose .txt or .csv File...</span>
                </>
              )}
            </button>
          </div>
        </div>

        {/* Option 2: Manual Add */}
        <div className="p-3.5 rounded border border-line bg-panel shadow-2xs flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 font-bold text-ink mb-1">
              <Plus className="w-4 h-4 text-accent" />
              <span className="text-sm">Add Specific Keyword</span>
            </div>
            <p className="text-[11.5px] text-dim dark:text-dim mb-2">
              Add individual IOC string or regular expression pattern.
            </p>
          </div>

          <form onSubmit={handleAddKeyword} className="flex flex-col gap-2">
            <div className="flex items-center gap-2">
              <input
                type="text"
                value={newKeyword}
                onChange={(e) => setNewKeyword(e.target.value)}
                placeholder="e.g. mimikatz, evil.exe, powershell -enc..."
                className="flex-1 bg-inset border border-line focus:border-accent rounded px-2.5 py-1.5 text-xs text-ink placeholder-slate-400 focus:outline-none font-mono"
              />
              <button
                type="submit"
                disabled={!newKeyword.trim() || isAdding}
                className="flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-btn hover:bg-btnh text-white font-semibold text-xs border border-btnh shadow-2xs transition-colors disabled:opacity-50 shrink-0 cursor-pointer"
              >
                {isAdding ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Plus className="w-3.5 h-3.5" />}
                <span>Add Keyword</span>
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-4">
              <label className="flex items-center gap-2 cursor-pointer select-none text-[11px] text-dim dark:text-dim">
                <input
                  type="checkbox"
                  checked={isRegex}
                  onChange={(e) => setIsRegex(e.target.checked)}
                  className="w-3.5 h-3.5 rounded border-line text-accent focus:ring-0 cursor-pointer"
                />
                <span>Treat as Regular Expression (Regex Pattern)</span>
              </label>

              <label className="flex items-center gap-2 cursor-pointer select-none text-[11px] text-dim dark:text-dim">
                <input
                  type="checkbox"
                  checked={caseSensitive}
                  onChange={(e) => setCaseSensitive(e.target.checked)}
                  className="w-3.5 h-3.5 rounded border-line text-accent focus:ring-0 cursor-pointer"
                />
                <span>Case Sensitive Match</span>
              </label>
            </div>
          </form>
        </div>
      </div>

      {/* Keywords Table Header & Search Filter */}
      <div className="px-4 py-2.5 bg-panel border-b border-line flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-2">
          <Hash className="w-4 h-4 text-accent" />
          <span className="font-bold text-xs uppercase tracking-wider text-ink">
            {localStagingMode
              ? `Staged Keyword List (${activeList.length} Staged for Case Run)`
              : `Keyword List (${activeList.length} Defined, ${totalHits.toLocaleString()} Hits)`}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <div className="relative w-52">
            <Search className="w-3 h-3 absolute left-2.5 top-2 text-slate-400 pointer-events-none" />
            <input
              type="text"
              value={tableSearch}
              onChange={(e) => setTableSearch(e.target.value)}
              placeholder="Filter list..."
              className="w-full bg-inset border border-line focus:border-accent rounded pl-7 pr-6 py-1 text-xs text-ink placeholder-slate-400 focus:outline-none"
            />
            {tableSearch && (
              <button
                onClick={() => setTableSearch('')}
                className="absolute right-2 top-1.5 text-slate-400 hover:text-dim dark:hover:text-ink cursor-pointer"
              >
                ✕
              </button>
            )}
          </div>

          {!localStagingMode && caseId.trim() ? (
            <>
              <button
                type="button"
                onClick={handleRunKeywordScan}
                disabled={isScanning || isLoading}
                className="px-2.5 py-1 rounded bg-btn hover:bg-btnh text-white text-xs font-semibold border border-btnh flex items-center gap-1 transition-colors cursor-pointer disabled:opacity-50"
                title="Re-scan all case evidence for configured keywords"
              >
                {isScanning ? <Loader2 className="w-3 h-3 animate-spin" /> : <Play className="w-3 h-3 fill-current" />}
                <span>Run Keyword Scan</span>
              </button>
              <button
                type="button"
                onClick={loadKeywords}
                disabled={isLoading}
                className="p-1.5 rounded border border-line bg-white hover:bg-panel2 dark:bg-app dark:hover:bg-panel2 text-dim dark:text-ink/80 transition-colors cursor-pointer"
                title="Refresh Hit Counts"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin text-accent' : ''}`} />
              </button>
            </>
          ) : (
            <span className="text-[11px] text-dim dark:text-dim italic">
              Staged keywords will be scanned automatically during Case Processing.
            </span>
          )}
        </div>
      </div>

      {/* Scrollable Keyword Table */}
      <div className="flex-1 overflow-y-auto p-4 bg-inset">
        {isLoading && activeList.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-12 text-slate-400 gap-2">
            <Loader2 className="w-6 h-6 animate-spin text-accent" />
            <span>Loading keywords...</span>
          </div>
        ) : filteredKeywords.length === 0 ? (
          <div className="p-8 text-center text-dim border border-dashed border-line rounded">
            {tableSearch ? (
              <p>No keywords match "{tableSearch}".</p>
            ) : (
              <div>
                <FileText className="w-8 h-8 text-slate-400 mx-auto mb-2" />
                <p className="font-semibold text-dim dark:text-dim mb-1">
                  No keyword lists configured for this case yet.
                </p>
                <p className="text-[11px] text-slate-400">
                  Upload a list of keywords/hashes/IOCs or add them individually above.
                </p>
              </div>
            )}
          </div>
        ) : (
          <div className="border border-line rounded overflow-hidden shadow-2xs bg-panel">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-app border-b border-line text-[11px] uppercase tracking-wider text-dim dark:text-dim font-semibold font-mono">
                  {[
                    { key: 'keyword', label: 'Keyword / Pattern', cls: 'py-2.5 px-3' },
                    { key: 'type', label: 'Type', cls: 'py-2.5 px-3' },
                    { key: 'source_file', label: 'Source List', cls: 'py-2.5 px-3' },
                    { key: 'hit_count', label: 'Hit Count', cls: 'py-2.5 px-3 text-right' },
                  ].map((col) => (
                    <th key={col.key} className={col.cls}>
                      <div className="flex items-center justify-between gap-1">
                        <span className="truncate">{col.label}</span>
                        <ColumnFilterButton
                          columnKey={col.key}
                          label={col.label}
                          isActive={Boolean(kwColFilters[col.key]?.length)}
                          onOpen={(k, e) => openKwColFilter(k, col.label, e)}
                        />
                      </div>
                    </th>
                  ))}
                  {onToggleKeywordFilter && <th className="py-2.5 px-3 text-center">Filter</th>}
                  <th className="py-2.5 px-3 text-center w-16">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line font-mono text-[11.5px]">
                {applyLocalColumnFilters(filteredKeywords, kwColFilters, kwColGetters).map((kw) => {
                  const isFiltered = selectedKeywordFilters.includes(kw.keyword);
                  const isDeleting = deletingId === kw.keyword_id;

                  return (
                    <tr
                      key={kw.keyword_id}
                      className="hover:bg-panel2/40 transition-colors"
                    >
                      <td className="py-2.5 px-3 font-semibold text-ink max-w-xs truncate">
                        <span title={kw.keyword}>{kw.keyword}</span>
                      </td>

                      <td className="py-2.5 px-3">
                        <span className="text-[10px] font-sans px-2 py-0.5 rounded border border-line bg-white dark:bg-app text-ink dark:text-ink/80 font-semibold">
                          {kw.is_regex ? 'Regex' : 'Exact String'}
                          {kw.case_sensitive ? ' (Aa)' : ''}
                        </span>
                      </td>

                      <td className="py-2.5 px-3 font-sans text-dim dark:text-dim text-xs">
                        {kw.source_file || 'Manual'}
                      </td>

                      <td className="py-2.5 px-3 text-right">
                        <span
                          className={`px-2 py-0.5 rounded text-[11px] font-bold ${
                            kw.hit_count > 0
                              ? 'badge-status-success'
                              : 'bg-inset dark:bg-app text-dim border border-line'
                          }`}
                        >
                          {kw.hit_count.toLocaleString()} hits
                        </span>
                      </td>

                      {onToggleKeywordFilter && (
                        <td className="py-2.5 px-3 text-center font-sans">
                          <button
                            onClick={() => onToggleKeywordFilter(kw.keyword)}
                            className={`p-1 rounded text-xs transition-colors cursor-pointer border ${
                              isFiltered
                                ? 'bg-btn text-white border-btnh font-bold'
                                : 'bg-white hover:bg-panel2 dark:bg-app dark:hover:bg-panel2 border-line text-dim dark:text-ink/80'
                            }`}
                            title={isFiltered ? 'Active filter' : 'Filter by this keyword'}
                          >
                            <Filter className="w-3 h-3" />
                          </button>
                        </td>
                      )}

                      <td className="py-2.5 px-3 text-center">
                        <button
                          onClick={() => handleDeleteKeyword(kw.keyword_id, kw.keyword)}
                          disabled={isDeleting}
                          className="p-1 rounded text-[#991b1b] dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/50 transition-colors cursor-pointer"
                          title="Delete keyword"
                        >
                          {isDeleting ? (
                            <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          ) : (
                            <Trash2 className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {activeKwColFilter && (
              <ColumnFilterPopover
                columnName={activeKwColFilter.colKey}
                displayLabel={activeKwColFilter.label}
                localItems={buildDistinctItems(filteredKeywords, kwColGetters[activeKwColFilter.colKey] || (() => ''))}
                currentFilterValues={kwColFilters[activeKwColFilter.colKey]}
                onApplyFilter={(col, vals) =>
                  setKwColFilters((prev) => ({ ...prev, [col]: vals.map((v) => String(v ?? '')) }))
                }
                onClearFilter={(col) =>
                  setKwColFilters((prev) => {
                    const next = { ...prev };
                    delete next[col];
                    return next;
                  })
                }
                onClose={() => setActiveKwColFilter(null)}
                position={activeKwColFilter.position}
              />
            )}
          </div>
        )}
      </div>
    </div>
  );

  if (!isModal) {
    return content;
  }

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-[60] flex items-center justify-center bg-black/60 backdrop-blur-xs p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-4xl max-h-[85vh] bg-panel border border-line rounded shadow-2xl flex flex-col overflow-hidden animate-in fade-in zoom-in-95 duration-150 text-ink"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Modal Top Header */}
        <div className="h-14 px-5 bg-app border-b border-line flex items-center justify-between shrink-0">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded bg-panel border border-line text-accent">
              <Hash className="w-5 h-5" />
            </div>
            <div>
              <h2 className="font-bold text-sm text-ink tracking-wide uppercase">
                WFT Keyword Lists Manager
              </h2>
              <span className="text-[11px] text-dim dark:text-dim font-mono">
                Case: {caseId}
              </span>
            </div>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 rounded hover:bg-line2 dark:hover:bg-panel2 text-dim hover:text-ink transition-colors cursor-pointer"
            title="Close"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="flex-1 overflow-hidden flex flex-col">{content}</div>

        {/* Modal Footer */}
        <div className="px-5 py-3 bg-app border-t border-line flex items-center justify-between shrink-0">
          <span className="text-[11px] text-dim dark:text-dim">
            Keywords are continuously indexed against evidence across all artifact tables.
          </span>
          <button
            onClick={onClose}
            className="px-4 py-2 rounded bg-white hover:bg-panel2 dark:bg-panel dark:hover:bg-panel2 border border-line text-ink font-semibold text-xs transition-colors cursor-pointer"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
