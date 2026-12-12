import React, { useState, useEffect, useMemo } from 'react';
import {
  Search,
  Check,
  X,
  Filter,
  RotateCcw,
  Loader2
} from 'lucide-react';
import { apiClient, DistinctValueItem } from '../api/client';

interface ColumnFilterPopoverProps {
  caseId?: string;
  tableName?: string;
  columnName: string;
  displayLabel?: string;
  localItems?: DistinctValueItem[];
  currentFilterValues: unknown[] | undefined;
  onApplyFilter: (columnName: string, selectedValues: unknown[]) => void;
  onClearFilter: (columnName: string) => void;
  onClose: () => void;
  position?: { top: number; left: number };
}

export function buildDistinctItems<T>(
  rows: T[],
  getter: (row: T) => unknown
): DistinctValueItem[] {
  const counts = new Map<string, number>();
  for (const r of rows) {
    const raw = getter(r);
    const key = raw === null || raw === undefined ? '' : String(raw);
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  return Array.from(counts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 500)
    .map(([value, count]) => ({ value, count }));
}

export function applyLocalColumnFilters<T>(
  rows: T[],
  filters: Record<string, string[]>,
  getters: Record<string, (row: T) => unknown>
): T[] {
  const activeEntries = Object.entries(filters).filter(
    ([, vals]) => Array.isArray(vals) && vals.length > 0
  );
  if (activeEntries.length === 0) return rows;
  const activeSets = activeEntries.map(([col, vals]) => ({
    getter: getters[col],
    allowed: new Set(vals.map((v) => String(v ?? ''))),
  }));
  return rows.filter((row) =>
    activeSets.every(({ getter, allowed }) => {
      if (!getter) return true;
      const raw = getter(row);
      const key = raw === null || raw === undefined ? '' : String(raw);
      return allowed.has(key);
    })
  );
}

interface ColumnFilterButtonProps {
  columnKey: string;
  label?: string;
  isActive: boolean;
  onOpen: (columnKey: string, e: React.MouseEvent<HTMLButtonElement>) => void;
}

export const ColumnFilterButton: React.FC<ColumnFilterButtonProps> = ({
  columnKey,
  label,
  isActive,
  onOpen,
}) => (
  <button
    type="button"
    onClick={(e) => {
      e.stopPropagation();
      onOpen(columnKey, e);
    }}
    title={isActive ? `Filtered: ${label || columnKey} (click to edit)` : `Filter ${label || columnKey}`}
    className={`inline-flex items-center justify-center p-0.5 rounded transition-colors cursor-pointer shrink-0 ml-1 ${
      isActive
        ? 'bg-accent/20 text-accent ring-1 ring-accent/50'
        : 'text-dim/70 hover:text-ink hover:bg-panel2'
    }`}
  >
    <Filter className="w-3 h-3" />
  </button>
);

export const ColumnFilterPopover: React.FC<ColumnFilterPopoverProps> = ({
  caseId,
  tableName,
  columnName,
  displayLabel,
  localItems,
  currentFilterValues,
  onApplyFilter,
  onClearFilter,
  onClose,
  position,
}) => {
  const [items, setItems] = useState<DistinctValueItem[]>(localItems ?? []);
  const [isLoading, setIsLoading] = useState<boolean>(!localItems);
  const [error, setError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedSet, setSelectedSet] = useState<Set<string>>(() => {
    if (currentFilterValues && currentFilterValues.length > 0) {
      return new Set(currentFilterValues.map((v) => String(v ?? '')));
    }
    return new Set();
  });
  const [isInitialSelectionAll] = useState<boolean>(
    !currentFilterValues || currentFilterValues.length === 0
  );

  // Fetch distinct values on mount (or use localItems when provided)
  useEffect(() => {
    if (localItems) {
      setItems(localItems);
      setIsLoading(false);
      setError(null);
      if (isInitialSelectionAll) {
        setSelectedSet(new Set(localItems.map((item) => String(item.value ?? ''))));
      }
      return;
    }
    if (!caseId || !tableName) {
      setItems([]);
      setIsLoading(false);
      return;
    }
    let isMounted = true;
    setIsLoading(true);
    setError(null);

    apiClient
      .getDistinctColumnValues(caseId, tableName, columnName)
      .then((data) => {
        if (!isMounted) return;
        setItems(data);
        if (isInitialSelectionAll) {
          setSelectedSet(new Set(data.map((item) => String(item.value ?? ''))));
        }
      })
      .catch((err) => {
        if (!isMounted) return;
        setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (isMounted) setIsLoading(false);
      });

    return () => {
      isMounted = false;
    };
  }, [caseId, tableName, columnName, localItems, isInitialSelectionAll]);

  const filteredItems = useMemo(() => {
    if (!searchQuery.trim()) return items;
    const q = searchQuery.toLowerCase();
    return items.filter((item) =>
      String(item.value ?? '').toLowerCase().includes(q)
    );
  }, [items, searchQuery]);

  const areAllFilteredSelected = useMemo(() => {
    if (filteredItems.length === 0) return false;
    return filteredItems.every((item) => selectedSet.has(String(item.value ?? '')));
  }, [filteredItems, selectedSet]);

  const toggleSelectAll = () => {
    setSelectedSet((prev) => {
      const next = new Set(prev);
      if (areAllFilteredSelected) {
        filteredItems.forEach((item) => next.delete(String(item.value ?? '')));
      } else {
        filteredItems.forEach((item) => next.add(String(item.value ?? '')));
      }
      return next;
    });
  };

  const toggleItem = (val: unknown) => {
    const key = String(val ?? '');
    setSelectedSet((prev) => {
      const next = new Set(prev);
      if (next.has(key)) {
        next.delete(key);
      } else {
        next.add(key);
      }
      return next;
    });
  };

  const handleApply = () => {
    if (items.length > 0 && selectedSet.size === items.length) {
      onClearFilter(columnName);
    } else {
      const selectedValues = Array.from(selectedSet);
      onApplyFilter(columnName, selectedValues);
    }
    onClose();
  };

  const handleClear = () => {
    onClearFilter(columnName);
    onClose();
  };

  // Close on Escape key
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [onClose]);

  return (
    <div
      className="fixed inset-0 z-[70] flex items-center justify-center bg-black/40 backdrop-blur-xs p-4 select-none"
      onClick={onClose}
    >
      <div
        className="w-80 max-w-full bg-panel border border-line rounded shadow-2xl overflow-hidden flex flex-col font-sans text-xs text-ink animate-in fade-in zoom-in-95 duration-150"
        style={
          position
            ? {
                position: 'absolute',
                top: Math.max(8, Math.min(position.top, window.innerHeight - 380)),
                left: Math.max(8, Math.min(position.left, window.innerWidth - 340)),
                margin: 0,
              }
            : undefined
        }
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="px-3.5 py-2.5 bg-app border-b border-line flex items-center justify-between">
          <div className="flex items-center gap-2 min-w-0">
            <Filter className="w-3.5 h-3.5 text-accent shrink-0" />
            <span className="font-bold truncate text-ink uppercase tracking-wide text-xs">
              Filter: {displayLabel || columnName}
            </span>
          </div>
          <button
            onClick={onClose}
            className="p-1 rounded hover:bg-line2 dark:hover:bg-panel2 text-dim hover:text-ink transition-colors cursor-pointer"
            title="Close"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>

        {/* Quick Search */}
        <div className="p-2.5 border-b border-line bg-panel">
          <div className="relative">
            <Search className="w-3.5 h-3.5 absolute left-2.5 top-2 text-slate-400 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search distinct values..."
              autoFocus
              className="w-full bg-inset border border-line focus:border-accent rounded pl-8 pr-7 py-1 text-xs text-ink placeholder-slate-400 focus:outline-none font-sans"
            />
            {searchQuery && (
              <button
                onClick={() => setSearchQuery('')}
                className="absolute right-2 top-1.5 text-slate-400 hover:text-dim dark:hover:text-ink cursor-pointer"
              >
                <X className="w-3 h-3" />
              </button>
            )}
          </div>
        </div>

        {/* Select All Checkbox */}
        <div className="px-3 py-2 border-b border-line bg-panel flex items-center justify-between">
          <label className="flex items-center gap-2 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={areAllFilteredSelected}
              onChange={toggleSelectAll}
              className="w-3.5 h-3.5 rounded border-line text-accent focus:ring-0 cursor-pointer"
            />
            <span className="font-semibold text-[11.5px] text-ink">
              (Select All)
            </span>
          </label>
          <span className="text-[10.5px] font-mono text-dim dark:text-dim">
            {selectedSet.size} of {items.length} selected
          </span>
        </div>

        {/* Distinct Values Scrollable List */}
        <div className="max-h-56 min-h-36 overflow-y-auto p-1.5 space-y-0.5 bg-panel divide-y divide-line">
          {isLoading ? (
            <div className="flex flex-col items-center justify-center py-8 text-slate-400 gap-2">
              <Loader2 className="w-5 h-5 animate-spin text-accent" />
              <span className="text-[11px] font-mono">Fetching distinct values...</span>
            </div>
          ) : error ? (
            <div className="p-4 text-center text-[#991b1b] dark:text-red-400 text-xs">
              Failed to load distinct values: {error}
            </div>
          ) : filteredItems.length === 0 ? (
            <div className="p-4 text-center text-slate-400 italic text-xs">
              No matching values found.
            </div>
          ) : (
            filteredItems.map((item, idx) => {
              const valStr = String(item.value ?? '');
              const displayVal = valStr.trim() === '' ? '(empty)' : valStr;
              const isChecked = selectedSet.has(valStr);

              return (
                <label
                  key={`${valStr}-${idx}`}
                  className={`flex items-center justify-between px-2.5 py-1.5 rounded cursor-pointer transition-colors hover:bg-inset dark:hover:bg-panel2 ${
                    isChecked ? 'bg-sel/40 dark:bg-sel/40' : ''
                  }`}
                >
                  <div className="flex items-center gap-2 min-w-0 pr-2">
                    <input
                      type="checkbox"
                      checked={isChecked}
                      onChange={() => toggleItem(item.value)}
                      className="w-3.5 h-3.5 rounded border-line text-accent focus:ring-0 cursor-pointer shrink-0"
                    />
                    <span
                      className={`truncate font-mono text-[11.5px] ${
                        valStr === ''
                          ? 'text-slate-400 italic'
                          : isChecked
                          ? 'text-accent font-bold'
                          : 'text-ink'
                      }`}
                      title={valStr}
                    >
                      {displayVal}
                    </span>
                  </div>
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-inset dark:bg-app text-dim dark:text-dim border border-line shrink-0">
                    {item.count.toLocaleString()}
                  </span>
                </label>
              );
            })
          )}
        </div>

        {/* Popover Footer: Apply & Clear Buttons */}
        <div className="p-2.5 bg-app border-t border-line flex items-center justify-between gap-2">
          <button
            onClick={handleClear}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded bg-white hover:bg-panel2 dark:bg-panel dark:hover:bg-panel2 text-ink dark:text-ink/80 border border-line font-semibold text-xs transition-colors cursor-pointer"
          >
            <RotateCcw className="w-3 h-3 text-dim" />
            <span>Clear</span>
          </button>

          <div className="flex items-center gap-2">
            <button
              onClick={onClose}
              className="px-3 py-1.5 rounded hover:bg-line2 dark:hover:bg-panel2 text-dim dark:text-ink/80 font-medium text-xs transition-colors cursor-pointer"
            >
              Cancel
            </button>
            <button
              onClick={handleApply}
              disabled={isLoading}
              className="flex items-center gap-1.5 px-4 py-1.5 rounded bg-btn hover:bg-btnh text-white font-semibold text-xs border border-btnh shadow-2xs transition-colors disabled:opacity-50 cursor-pointer"
            >
              <Check className="w-3.5 h-3.5" />
              <span>Apply</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
