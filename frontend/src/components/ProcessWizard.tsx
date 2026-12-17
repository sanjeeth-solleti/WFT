import React, { useState, useEffect, useRef } from 'react';
import {
  Play,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Terminal,
  Cpu,
  Shield,
  RefreshCw,
  FolderOpen,
  Zap,
  Activity,
  Search,
  FileText,
  Disc,
  ListChecks,
  ArrowLeft,
  ArrowRight,
  Eye,
  Check,
  X,
  Hash,
  MinusCircle,
  Database,
} from 'lucide-react';
import {
  apiClient,
  ProcessCaseRequest,
  CaseStatusResponse,
  ProcessingLog,
  ValidatePathResponse,
} from '../api/client';
import { KeywordManager, StagedKeywordItem } from './KeywordManagerModal';
import { FileBrowserModal } from './FileBrowserModal';
import { useResizable, ResizeHandle } from './ResizeHandle';
import { formatArtifactTimestamp, useDisplayTz } from '../utils/displayTime';
import {
  ColumnFilterPopover,
  ColumnFilterButton,
  buildDistinctItems,
  applyLocalColumnFilters,
} from './ColumnFilterPopover';

export interface ProcessWizardPersistedState {
  currentStep: number;
  caseName: string;
  caseNumber: string;
  examinerName: string;
  caseNotes: string;
  sourceType: 'folder' | 'live_triage' | 'image' | 'directory';
  sourcePath: string;
  targetStorageDir: string;
  selectedPreset: 'quick' | 'comprehensive' | 'malware' | 'custom';
  selectedCategory: string;
  selectedArtifactIds: string[];
  enableYara: boolean;
  enableIoc: boolean;
  enableOcr: boolean;
  enableStinger: boolean;
  enableHindsight: boolean;
  maxWorkers: number;
  initialKeywords: StagedKeywordItem[];
  activeCaseId: string;
  statusData: CaseStatusResponse | null;
  hasCustomCaseName?: boolean;
}

interface ProcessWizardProps {
  currentCaseId: string;
  onCaseCreated: (newCaseId: string) => void;
  isOpenAsModal?: boolean;
  onCloseModal?: () => void;
  onNavigateToExamine?: () => void;
  persistedState?: ProcessWizardPersistedState | null;
  onPersistState?: (state: ProcessWizardPersistedState, commitForCaseId?: string) => void;
  onProcessingComplete?: (caseId: string) => void;
  initialStep?: number;
}

interface CatalogItem {
  id: string;
  name: string;
  tool: string;
  desc: string;
}

interface CategoryCatalog {
  category: string;
  icon: string;
  items: CatalogItem[];
}

const ARTIFACT_CATEGORIES_CATALOG: CategoryCatalog[] = [
  {
    category: 'Operating System',
    icon: 'os',
    items: [
      { id: 'os_evtx', name: 'Event Logs (EVTX)', tool: 'EvtxECmd.exe', desc: 'Security, System, PowerShell, Sysmon, Defender, TerminalServices' },
      { id: 'os_tasks', name: 'Scheduled Tasks (XML)', tool: 'CorporateIRParser', desc: 'Windows scheduled job definitions, triggers, and execution actions' },
      { id: 'os_powershell', name: 'PowerShell History', tool: 'CorporateIRParser', desc: 'ConsoleHost_history.txt command-line audit trail' },
      { id: 'os_wxt_activity', name: 'Windows Timeline Activities', tool: 'WxTCmd.exe', desc: 'User activity history and app engagement from ActivitiesCache.db' },
      { id: 'os_hosts', name: 'Hosts File', tool: 'WindowsArtifactsParser', desc: 'hosts file DNS redirections' },
      { id: 'os_defender_mplog', name: 'Defender MPLog', tool: 'WindowsArtifactsParser', desc: 'Defender detections, exclusions, remediation' },
      { id: 'os_pca', name: 'Program Compatibility Assistant', tool: 'WindowsArtifactsParser', desc: 'PCA app launch records (Win11)' },
      { id: 'os_sticky_notes', name: 'Sticky Notes', tool: 'WindowsArtifactsParser', desc: 'plum.sqlite notes' },
      { id: 'os_firewall_log', name: 'Windows Firewall Log', tool: 'WindowsArtifactsParser', desc: 'pfirewall.log connections' },
      { id: 'os_wmi_persistence', name: 'WMI Persistence (OBJECTS.DATA)', tool: 'WindowsArtifactsParser', desc: 'EventFilter, CommandLine/ActiveScript consumers and bindings' },
      { id: 'os_notepad_tabstate', name: 'Notepad TabState (Win11)', tool: 'WindowsArtifactsParser', desc: 'Unsaved and recent Windows 11 Notepad tab buffers' },
      { id: 'os_bits_jobs', name: 'BITS Transfer Jobs', tool: 'WindowsArtifactsParser', desc: 'Background Intelligent Transfer Service URLs & local paths (qmgr)' },
      { id: 'os_rdp_cache', name: 'RDP Bitmap Cache', tool: 'WindowsArtifactsParser', desc: 'Terminal Server Client bitmap cache inventory (.bin/.bmc)' },
    ],
  },
  {
    category: 'Program Execution',
    icon: 'exec',
    items: [
      { id: 'os_prefetch', name: 'Prefetch (PECmd)', tool: 'PECmd.exe', desc: 'Process executions, run counts, volume serials, loaded DLLs' },
      { id: 'os_amcache_files', name: 'Amcache File Entries', tool: 'AmcacheParser.exe', desc: 'Unassociated files, installed programs, and SHA1 hashes' },
      { id: 'os_shimcache', name: 'AppCompatCache (ShimCache)', tool: 'AppCompatCacheParser.exe', desc: 'Application compatibility database and executed binary paths' },
      { id: 'view_userassist', name: 'UserAssist Execution', tool: 'RECmd.exe', desc: 'GUI program launches decrypted from ROT13 UserAssist keys' },
      { id: 'view_bam_dam', name: 'BAM / DAM Execution', tool: 'RECmd.exe', desc: 'Background Activity Moderator & Desktop Activity Moderator execution' },
      { id: 'os_recentfilecache', name: 'RecentFileCache', tool: 'RecentFileCacheParser.exe', desc: 'RecentFileCache.bcf execution paths for Windows 7/8/Server' },
    ],
  },
  {
    category: 'File System',
    icon: 'fs',
    items: [
      { id: 'fs_mft', name: 'Master File Table ($MFT)', tool: 'MFTECmd.exe', desc: 'NTFS master file table: $STANDARD_INFORMATION & $FILE_NAME timestamps' },
      { id: 'fs_usnjrnl', name: 'USN Change Journal ($J)', tool: 'MFTECmd.exe', desc: 'NTFS change journal tracking file modifications, deletions, and moves' },
      { id: 'fs_shellbags', name: 'ShellBags (Folder Access)', tool: 'SBECmd.exe', desc: 'Folder access history, desktop view preferences, and network shares' },
      { id: 'fs_lnk', name: 'LNK Shortcut Files', tool: 'LECmd.exe', desc: 'Windows shortcut files tracking opened documents, drives, and MAC addresses' },
      { id: 'fs_jumplist_auto', name: 'Jump Lists (Auto & Custom)', tool: 'JLECmd.exe', desc: 'AutomaticDestinations and CustomDestinations taskbar jump lists' },
      { id: 'fs_recyclebin', name: 'Recycle Bin ($I)', tool: 'RBCmd.exe', desc: 'Deleted file records, original paths, file sizes, deletion timestamps' },
    ],
  },
  {
    category: 'Recovery, Carving & Bulk Extractor',
    icon: 'recovery',
    items: [
      {
        id: 'fs_vss',
        name: 'Volume Shadow Copies (VSS)',
        tool: 'pyvshadow / dissect.vss',
        desc: 'Enumerate offline & live NTFS Volume Shadow Copy snapshots and differentially parse historical/deleted Registry, EVTX, Browser, and user files',
      },
      {
        id: 'carve_files',
        name: 'Data Carving (Unallocated & Deleted)',
        tool: 'DataCarver (Multi-Threaded)',
        desc: 'Multi-threaded signature & structural carving of deleted JPEG, PNG, GIF, PDF, Office/ZIP, SQLite, EVTX, Registry, LNK, PST/OST, and PE files',
      },
      {
        id: 'bulk_extractor',
        name: 'Bulk Extractor (Open-Source Feature & IOC Scanner)',
        tool: 'bulk_extractor64.exe (-j threads)',
        desc: 'High-speed C++ multi-threaded stream & E01 scanner extracting emails, URLs, domains, IPs, EXIF, WinPE, LNK, Prefetch, and carved streams',
      },
    ],
  },
  {
    category: 'Registry & Persistence',
    icon: 'reg',
    items: [
      { id: 'registry_recmd', name: 'Registry Hives (RECmd)', tool: 'RECmd.exe', desc: 'Kroll Batch RECmd registry hive analysis across SYSTEM, SOFTWARE, NTUSER' },
      { id: 'view_autoruns', name: 'AutoRuns & Persistence', tool: 'RECmd.exe', desc: 'Run keys, Services, Winlogon, Image File Execution Options' },
      { id: 'os_rdp_mru', name: 'RDP Connection MRU', tool: 'NativeRegistryParser', desc: 'Terminal Server Client Default MRU hosts and Servers UsernameHints' },
      { id: 'os_office_mru', name: 'Microsoft Office MRU', tool: 'NativeRegistryParser', desc: 'Word/Excel/PowerPoint File & Place MRU and Trusted Documents' },
      { id: 'os_capability_access', name: 'Capability Access Manager', tool: 'NativeRegistryParser', desc: 'Camera, microphone, and location access timestamps per app' },
      { id: 'os_mountpoints2', name: 'Explorer MountPoints2', tool: 'NativeRegistryParser', desc: 'Per-user mounted volumes and UNC network shares' },
      { id: 'sqlecmd', name: 'SQLECmd SQLite Hunting', tool: 'SQLECmd.exe', desc: 'Map-driven SQLite forensic hunting across Windows & application databases' },
    ],
  },
  {
    category: 'Network, SRUM & SUM',
    icon: 'net',
    items: [
      { id: 'network_srum_app', name: 'SRUM App Resource Usage', tool: 'SrumECmd.exe', desc: 'System Resource Usage Monitor: CPU runtime, foreground/background cycles' },
      { id: 'network_srum_net', name: 'SRUM Network Data Usage', tool: 'SrumECmd.exe', desc: 'Bytes sent and received per executable and network interface' },
      { id: 'network_srum_conn', name: 'SRUM Network Connections', tool: 'SrumECmd.exe', desc: 'Connected duration, timestamps, and interface LUIDs' },
      { id: 'network_sum', name: 'User Access Logging (SUM)', tool: 'SumECmd.exe', desc: 'Server user access logging database (Current.mdb)' },
    ],
  },
  {
    category: 'USB & External Devices',
    icon: 'usb',
    items: [
      { id: 'usb_devices', name: 'Connected USB Devices', tool: 'USBDeviceCorrelator', desc: 'Correlated USB devices: vendor, product, serial number, volume GUIDs' },
      { id: 'view_usb_devices', name: 'USB Registry Activity', tool: 'RECmd.exe', desc: 'USBSTOR, MountedDevices, and EMDMgmt registry keys' },
    ],
  },
  {
    category: 'Web Related',
    icon: 'web',
    items: [
      { id: 'browser_history', name: 'Browser History', tool: 'ChromiumParser / FirefoxParser', desc: 'Chrome, Edge, Brave, and Firefox visited URLs and visit timestamps' },
      { id: 'browser_downloads', name: 'Browser Downloads', tool: 'ChromiumParser', desc: 'Downloaded filenames, source URLs, danger types, and file sizes' },
      { id: 'browser_logins', name: 'Saved Logins & Passwords', tool: 'ChromiumParser', desc: 'Origin URLs, usernames, created dates, and usage counts' },
    ],
  },
  {
    category: 'Chat & Collaboration',
    icon: 'chat',
    items: [
      { id: 'chat_messages', name: 'Chat Messages', tool: 'ChatParser', desc: 'Microsoft Teams, Discord, and Slack message records and timestamps' },
      { id: 'parsed_notifications', name: 'App Toast Notifications', tool: 'ChatParser', desc: 'Windows Push Notification database toast alerts' },
      { id: 'parsed_rmm_sessions', name: 'Remote Desktop & RMM Sessions', tool: 'CorporateIRParser', desc: 'AnyDesk, TeamViewer, and RustDesk incoming/outgoing connection logs' },
    ],
  },
  {
    category: 'Email & Calendar',
    icon: 'email',
    items: [
      { id: 'emails', name: 'Emails & Mailboxes', tool: 'EmailParser', desc: 'Outlook PST, OST, MSG, and RFC 822 EML messages with attachment extraction' },
    ],
  },
  {
    category: 'Cloud',
    icon: 'cloud',
    items: [
      { id: 'cloud_files', name: 'Cloud Storage Synced Files', tool: 'CloudParser', desc: 'OneDrive SyncEngineDatabase and Google Drive metadata' },
    ],
  },
  {
    category: 'Documents',
    icon: 'doc',
    items: [
      { id: 'documents_metadata', name: 'Documents & Zone.Identifier', tool: 'DocumentParser', desc: 'Office & PDF metadata, authors, and Mark-of-the-Web (MOTW) Zone.Identifier' },
    ],
  },
  {
    category: 'Media',
    icon: 'media',
    items: [
      { id: 'media_files', name: 'Media, Thumbnails & EXIF', tool: 'MediaParser', desc: 'JPEG, PNG, MP4, thumbcache extraction and EXIF camera geolocation' },
    ],
  },
  {
    category: 'Malware & Threat Hunting',
    icon: 'shield',
    items: [
      { id: 'file_enrichment', name: 'SHA256 & Threat Analysis', tool: 'FileEnrichmentEngine', desc: 'Cryptographic hashing, extension mismatch, and archive unpacking' },
      { id: 'artifact_yara_hits', name: 'YARA-X Malware Rule Matches', tool: 'YARA-X', desc: 'Compiled rule scanning for webshells, beacons, mimikatz, credential dumpers' },
      { id: 'artifact_stinger_hits', name: 'Trellix Stinger Malware Scan', tool: 'stinger64.exe', desc: 'Trellix Stinger rootkit, trojan, and malware binary signature scanning' },
      { id: 'artifact_ocr_results', name: 'RapidOCR Text Extraction', tool: 'RapidOCR', desc: 'OnnxRuntime optical character recognition for screenshots, memes, and scans' },
    ],
  },
];

const HEAVY_OPT_IN_IDS = new Set(['fs_vss', 'carve_files', 'bulk_extractor']);
const ALL_CATALOG_IDS = new Set<string>(
  ARTIFACT_CATEGORIES_CATALOG.flatMap((cat) => cat.items.map((item) => item.id))
);

const FIXED_MAX_WORKERS = 32;

function formatDurationMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '0ms';
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const totalSec = ms / 1000;
  if (totalSec < 60) return `${totalSec.toFixed(1)}s`;
  const mins = Math.floor(totalSec / 60);
  const secs = Math.round(totalSec % 60);
  if (mins < 60) return `${mins}m ${secs}s`;
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  return `${hrs}h ${remMins}m`;
}

function normPath(p: string): string {
  return (p || '').trim().replace(/^["']|["']$/g, '').replace(/[\\/]+$/, '').toLowerCase();
}

function isSameOrSubpath(targetRaw: string, sourceRaw: string): boolean {
  const normTarget = normPath(targetRaw);
  const normSource = normPath(sourceRaw);
  if (!normTarget || !normSource) return false;
  return (
    normTarget === normSource ||
    normTarget.startsWith(normSource + '\\') ||
    normTarget.startsWith(normSource + '/')
  );
}

export const ProcessWizard: React.FC<ProcessWizardProps> = ({
  currentCaseId,
  onCaseCreated,
  isOpenAsModal = false,
  onCloseModal,
  onNavigateToExamine,
  persistedState = null,
  onPersistState,
  onProcessingComplete,
  initialStep,
}) => {
  const defaultDateCaseName = `Incident_${new Date().toISOString().slice(0, 10).replace(/-/g, '')}`;
  const defaultCaseNumber = `DFIR-${new Date().getFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`;

  const [currentStep, setCurrentStep] = useState<number>(() => {
    if (persistedState && typeof persistedState.currentStep === 'number') {
      return persistedState.currentStep;
    }
    if (typeof initialStep === 'number') {
      return initialStep;
    }
    if (!isOpenAsModal && currentCaseId) {
      return 4;
    }
    return 1;
  });

  const [hasCustomCaseName, setHasCustomCaseName] = useState<boolean>(
    () => Boolean(persistedState?.hasCustomCaseName)
  );
  const [caseName, setCaseName] = useState<string>(
    () => persistedState?.caseName || (!isOpenAsModal && currentCaseId ? currentCaseId : defaultDateCaseName)
  );
  const [caseNumber, setCaseNumber] = useState<string>(
    () => persistedState?.caseNumber || defaultCaseNumber
  );
  const [examinerName, setExaminerName] = useState<string>(
    () => persistedState?.examinerName || ''
  );
  const [caseNotes, setCaseNotes] = useState<string>(
    () => persistedState?.caseNotes || ''
  );

  const [sourceType, setSourceType] = useState<'folder' | 'live_triage' | 'image' | 'directory'>(
    () => persistedState?.sourceType || 'image'
  );
  const [sourcePath, setSourcePath] = useState<string>(
    () => persistedState?.sourcePath || ''
  );

  const [pathValidation, setPathValidation] = useState<ValidatePathResponse | null>(null);
  const [isValidatingPath, setIsValidatingPath] = useState<boolean>(false);
  const [targetStorageDir, setTargetStorageDir] = useState<string>(
    () => persistedState?.targetStorageDir || ''
  );

  const [fileBrowserOpen, setFileBrowserOpen] = useState<boolean>(false);
  const [fileBrowserMode, setFileBrowserMode] = useState<'file' | 'folder'>('file');
  const [fileBrowserTarget, setFileBrowserTarget] = useState<'evidence' | 'storage'>('evidence');

  const openInAppBrowser = (target: 'evidence' | 'storage', mode: 'file' | 'folder') => {
    setFileBrowserTarget(target);
    setFileBrowserMode(mode);
    setFileBrowserOpen(true);
  };

  const handleInAppSelect = (selectedPath: string) => {
    const clean = selectedPath.trim().replace(/^["']|["']$/g, '').trim();
    if (fileBrowserTarget === 'evidence') {
      setSourcePath(clean);
      const lower = clean.toLowerCase();
      const isImg = ['.e01', '.ex01', '.vhdx', '.vhd', '.vmdk', '.raw', '.dd', '.img', '.iso', '.001'].some(ext => lower.endsWith(ext));
      setSourceType(isImg ? 'image' : 'folder');
      validateInputPath(clean);
    } else {
      setTargetStorageDir(clean);
    }
  };

  const validateInputPath = async (p: string) => {
    const clean = p.trim().replace(/^["']|["']$/g, '').trim();
    if (!clean) {
      setPathValidation(null);
      return;
    }
    setIsValidatingPath(true);
    try {
      const res = await apiClient.validatePath(clean);
      setPathValidation(res);
      if (res.valid) {
        if (res.is_dir) {
          setSourceType('folder');
        } else if (res.is_image || res.is_file) {
          setSourceType('image');
        }
      }
    } catch (err) {
      setPathValidation({
        valid: false,
        exists: false,
        path: clean,
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setIsValidatingPath(false);
    }
  };

  useEffect(() => {
    if (!sourcePath.trim()) {
      setPathValidation(null);
      return;
    }
    const clean = sourcePath.trim().replace(/^["']|["']$/g, '').trim();
    const timer = setTimeout(() => {
      validateInputPath(clean);
    }, 350);
    return () => clearTimeout(timer);
  }, [sourcePath]);

  const [selectedPreset, setSelectedPreset] = useState<'quick' | 'comprehensive' | 'malware' | 'custom'>(
    () => persistedState?.selectedPreset || 'custom'
  );
  const [selectedCategory, setSelectedCategory] = useState<string>(
    () => persistedState?.selectedCategory || 'Operating System'
  );
  const [selectedArtifactIds, setSelectedArtifactIds] = useState<Set<string>>(() => {
    if (persistedState?.selectedArtifactIds && persistedState.selectedArtifactIds.length > 0) {
      return new Set(persistedState.selectedArtifactIds);
    }
    const std = new Set<string>();
    ARTIFACT_CATEGORIES_CATALOG.forEach((cat) =>
      cat.items.forEach((item) => {
        if (!HEAVY_OPT_IN_IDS.has(item.id)) {
          std.add(item.id);
        }
      })
    );
    std.add('web_hindsight');
    return std;
  });
  const [enableYara, setEnableYara] = useState<boolean>(
    () => persistedState?.enableYara ?? true
  );
  const [enableIoc, setEnableIoc] = useState<boolean>(
    () => persistedState?.enableIoc ?? true
  );
  const [enableOcr, setEnableOcr] = useState<boolean>(
    () => persistedState?.enableOcr ?? true
  );
  const [enableStinger, setEnableStinger] = useState<boolean>(
    () => persistedState?.enableStinger ?? true
  );
  const [enableHindsight, setEnableHindsight] = useState<boolean>(
    () => persistedState?.enableHindsight ?? true
  );
  const maxWorkers = FIXED_MAX_WORKERS;
  const [initialKeywords, setInitialKeywords] = useState<StagedKeywordItem[]>(
    () => persistedState?.initialKeywords || []
  );
  const [step3SubTab, setStep3SubTab] = useState<'artifacts' | 'keywords'>('artifacts');

  // Strictly synchronized booleans & catalog count from Step 3 checkboxes:
  const enableVss = selectedArtifactIds.has('fs_vss');
  const enableDataCarving = selectedArtifactIds.has('carve_files');
  const enableBulkExtractor = selectedArtifactIds.has('bulk_extractor');
  const selectedCatalogCount = Array.from(selectedArtifactIds).filter((id) =>
    ALL_CATALOG_IDS.has(id)
  ).length;

  const isTargetSameAsSource = isSameOrSubpath(targetStorageDir, sourcePath);

  const step3ContainerRef = useRef<HTMLDivElement>(null);
  const step3Left = useResizable({
    initialWidth: 288,
    minWidth: 200,
    maxWidth: 500,
    storageKey: 'wft_process_step3_left_width',
    direction: 'left',
    containerRef: step3ContainerRef,
    minCenterWidth: 320,
  });

  const [activeCaseId, setActiveCaseId] = useState<string>(
    () => persistedState?.activeCaseId || (isOpenAsModal ? '' : currentCaseId)
  );
  const [statusData, setStatusData] = useState<CaseStatusResponse | null>(
    () => persistedState?.statusData || null
  );
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submissionError, setSubmissionError] = useState<string | null>(null);
  const [logSearch, setLogSearch] = useState('');
  const [moduleFilter, setModuleFilter] = useState('ALL');
  const [logColFilters, setLogColFilters] = useState<Record<string, string[]>>({});
  const [activeLogColFilter, setActiveLogColFilter] = useState<{
    colKey: string;
    label: string;
    position: { top: number; left: number };
  } | null>(null);
  const openLogColFilter = (colKey: string, label: string, e: React.MouseEvent<HTMLButtonElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    setActiveLogColFilter({ colKey, label, position: { top: rect.bottom + 6, left: rect.left } });
  };
  const logColGetters: Record<string, (l: ProcessingLog) => unknown> = {
    module_name: (l) => l.module_name || '',
    command_executed: (l) => l.command_executed || '',
    status: (l) => l.status || '',
    duration_ms: (l) => (l.duration_ms < 1000 ? `${l.duration_ms}ms` : `${(l.duration_ms / 1000).toFixed(1)}s`),
    rows_ingested: (l) => l.rows_ingested ?? 0,
    timestamp_utc: (l) => (l.timestamp_utc ? formatArtifactTimestamp(l.timestamp_utc).slice(11) : ''),
  };
  const [isLogDrawerExpanded, setIsLogDrawerExpanded] = useState(false);
  const [hideNoData, setHideNoData] = useState(false);
  const displayTz = useDisplayTz();
  const prevStatusRef = useRef<string | undefined>(persistedState?.statusData?.status);
  const prevCurrentCaseIdRef = useRef<string>(currentCaseId);
  const hasCustomCaseNameRef = useRef<boolean>(hasCustomCaseName);
  hasCustomCaseNameRef.current = hasCustomCaseName;

  useEffect(() => {
    const prevPropCaseId = prevCurrentCaseIdRef.current;
    prevCurrentCaseIdRef.current = currentCaseId;
    if (
      !isOpenAsModal &&
      currentCaseId &&
      currentCaseId !== prevPropCaseId &&
      currentCaseId !== activeCaseId &&
      statusData?.status !== 'RUNNING' &&
      !isSubmitting
    ) {
      setActiveCaseId(currentCaseId);
      if (persistedState && persistedState.activeCaseId === currentCaseId) {
        setCaseName(persistedState.caseName || currentCaseId);
        setCaseNumber(persistedState.caseNumber || '');
        setExaminerName(persistedState.examinerName || '');
        setCaseNotes(persistedState.caseNotes || '');
        setSourcePath(persistedState.sourcePath || '');
        setSourceType(persistedState.sourceType || 'image');
        setTargetStorageDir(persistedState.targetStorageDir || '');
        setHasCustomCaseName(Boolean(persistedState.hasCustomCaseName));
        setStatusData(persistedState.statusData || null);
      } else {
        setHasCustomCaseName(false);
        setCaseName(currentCaseId);
        setCaseNumber('');
        setExaminerName('');
        setCaseNotes('');
        setSourcePath('');
        setTargetStorageDir('');
        setStatusData(null);
      }
    }
  }, [currentCaseId, isOpenAsModal, activeCaseId, statusData?.status, isSubmitting, persistedState]);

  useEffect(() => {
    if (!activeCaseId) return;
    setStatusData((prev) => (prev && prev.case_id !== activeCaseId ? null : prev));

    let isMounted = true;
    const fetchStatus = async () => {
      try {
        const res = await apiClient.getCaseStatus(activeCaseId);
        if (!isMounted) return;
        setStatusData((prev) => {
          if (
            prev &&
            prev.case_id === res.case_id &&
            res.status === 'RUNNING' &&
            (!res.logs || res.logs.length === 0) &&
            prev.logs &&
            prev.logs.length > 0
          ) {
            return { ...res, logs: prev.logs, total_logs: prev.total_logs };
          }
          return res;
        });

        // Hydrate case details from backend metadata without overwriting user edits (functional updaters avoid stale closures)
        if (!isOpenAsModal && res.case_metadata && Object.keys(res.case_metadata).length > 0) {
          const meta = res.case_metadata;
          if (!hasCustomCaseNameRef.current && (meta.case_name || res.case_name)) {
            setCaseName(String(meta.case_name || res.case_name));
          }
          if (meta.case_number) {
            setCaseNumber((prev) => prev || String(meta.case_number));
          }
          if (meta.examiner) {
            setExaminerName((prev) => prev || String(meta.examiner));
          }
          if (meta.notes) {
            setCaseNotes((prev) => prev || String(meta.notes));
          }
          if (meta.target_dir) {
            setTargetStorageDir((prev) => prev || String(meta.target_dir));
          }
          if (meta.source_path) {
            setSourcePath((prev) => {
              if (prev) return prev;
              if (meta.source_type) {
                const st = String(meta.source_type);
                if (st === 'folder' || st === 'image' || st === 'live_triage' || st === 'directory') {
                  setSourceType(st);
                }
              }
              return String(meta.source_path);
            });
          }
        }

        const prevStatus = prevStatusRef.current;
        prevStatusRef.current = res.status;
        if (
          prevStatus === 'RUNNING' &&
          (res.status === 'SUCCESS' || res.status === 'COMPLETED')
        ) {
          onProcessingComplete?.(activeCaseId);
        }
      } catch (err) {
        console.warn(`Failed to fetch status for case ${activeCaseId}:`, err);
      }
    };

    fetchStatus();

    const interval = setInterval(() => {
      if (statusData?.status === 'RUNNING' || isSubmitting) {
        fetchStatus();
      }
    }, 2000);

    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, [activeCaseId, statusData?.status, isSubmitting]);

  const buildPersistedSnapshot = (
    overrides?: Partial<ProcessWizardPersistedState>
  ): ProcessWizardPersistedState => ({
    currentStep,
    caseName,
    caseNumber,
    examinerName,
    caseNotes,
    sourceType,
    sourcePath,
    targetStorageDir,
    selectedPreset,
    selectedCategory,
    selectedArtifactIds: Array.from(selectedArtifactIds),
    enableYara,
    enableIoc,
    enableOcr,
    enableStinger,
    enableHindsight,
    maxWorkers,
    initialKeywords,
    activeCaseId,
    statusData,
    hasCustomCaseName,
    ...overrides,
  });

  // Persist wizard state in tab mode and for any active/started modal session so closing the modal never leaves stale RUNNING status
  useEffect(() => {
    if (!onPersistState) return;
    if (!isOpenAsModal || (activeCaseId && statusData && statusData.case_id === activeCaseId)) {
      onPersistState(buildPersistedSnapshot());
    }
  }, [
    isOpenAsModal,
    currentStep,
    caseName,
    caseNumber,
    examinerName,
    caseNotes,
    sourceType,
    sourcePath,
    targetStorageDir,
    selectedPreset,
    selectedCategory,
    selectedArtifactIds,
    enableYara,
    enableIoc,
    enableOcr,
    enableStinger,
    enableHindsight,
    maxWorkers,
    initialKeywords,
    activeCaseId,
    statusData,
    hasCustomCaseName,
  ]);

  const syncEngineBooleansFromSet = (ids: Set<string>, includeHindsight = true) => {
    setEnableYara(ids.has('artifact_yara_hits'));
    setEnableStinger(ids.has('artifact_stinger_hits'));
    setEnableOcr(ids.has('artifact_ocr_results'));
    setEnableIoc(ids.has('file_enrichment'));
    if (includeHindsight) {
      const hasWeb =
        ids.has('browser_history') ||
        ids.has('browser_downloads') ||
        ids.has('browser_logins');
      setEnableHindsight(hasWeb);
    }
  };

  const applyPreset = (preset: 'quick' | 'comprehensive' | 'malware') => {
    const next = new Set<string>();
    if (preset === 'quick') {
      [
        'os_evtx',
        'os_prefetch',
        'fs_lnk',
        'os_shimcache',
        'usb_devices',
        'browser_history',
        'registry_recmd',
        'view_autoruns',
      ].forEach((id) => next.add(id));
      setSelectedArtifactIds(next);
      setEnableYara(false);
      setEnableIoc(false);
      setEnableOcr(false);
      setEnableStinger(false);
      setEnableHindsight(false);
      setSelectedPreset('quick');
    } else if (preset === 'malware') {
      ARTIFACT_CATEGORIES_CATALOG.forEach((cat) =>
        cat.items.forEach((item) => {
          if (
            item.id !== 'fs_vss' &&
            item.id !== 'carve_files' &&
            item.id !== 'artifact_ocr_results'
          ) {
            next.add(item.id);
          }
        })
      );
      next.add('bulk_extractor');
      next.add('web_hindsight');
      setSelectedArtifactIds(next);
      setEnableYara(true);
      setEnableIoc(true);
      setEnableStinger(true);
      setEnableHindsight(true);
      setEnableOcr(false);
      setSelectedPreset('malware');
    } else {
      // Comprehensive IR: checks ALL 42 catalog items including fs_vss, carve_files, bulk_extractor + web_hindsight
      ARTIFACT_CATEGORIES_CATALOG.forEach((cat) => cat.items.forEach((item) => next.add(item.id)));
      next.add('web_hindsight');
      setSelectedArtifactIds(next);
      setEnableYara(true);
      setEnableIoc(true);
      setEnableOcr(true);
      setEnableStinger(true);
      setEnableHindsight(true);
      setSelectedPreset('comprehensive');
    }
  };

  const toggleArtifact = (id: string) => {
    setSelectedPreset('custom');
    setSelectedArtifactIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      syncEngineBooleansFromSet(next, true);
      return next;
    });
  };

  const toggleCategoryAll = (catName: string, select: boolean) => {
    const cat = ARTIFACT_CATEGORIES_CATALOG.find((c) => c.category === catName);
    if (!cat) return;
    setSelectedPreset('custom');
    setSelectedArtifactIds((prev) => {
      const next = new Set(prev);
      cat.items.forEach((item) => {
        if (select) next.add(item.id);
        else next.delete(item.id);
      });
      syncEngineBooleansFromSet(next, true);
      return next;
    });
  };

  const toggleAllGlobally = (select: boolean) => {
    setSelectedPreset('custom');
    const next = new Set<string>();
    if (select) {
      ARTIFACT_CATEGORIES_CATALOG.forEach((cat) => cat.items.forEach((item) => next.add(item.id)));
      next.add('web_hindsight');
    }
    setSelectedArtifactIds(next);
    syncEngineBooleansFromSet(next, true);
  };

  const isProcessingRunning = isSubmitting || statusData?.status === 'RUNNING';
  const procStatus = statusData?.status;
  const [elapsedNow, setElapsedNow] = useState(Date.now());
  useEffect(() => {
    if (procStatus !== 'RUNNING') return;
    setElapsedNow(Date.now());
    const t = setInterval(() => setElapsedNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [procStatus]);
  const isProcessingCompleted =
    statusData?.status === 'SUCCESS' || statusData?.status === 'COMPLETED';
  const canExamineArtifacts = Boolean(
    onNavigateToExamine &&
      !isProcessingRunning &&
      (isOpenAsModal
        ? Boolean(activeCaseId && isProcessingCompleted)
        : Boolean(activeCaseId || currentCaseId) &&
          (statusData ? isProcessingCompleted || statusData.status === 'IDLE' : Boolean(currentCaseId)))
  );

  // Single-click Process Evidence: starts immediately and stays on Step 4 (live Execution Monitor)
  const handleStartProcessing = async () => {
    if (isSubmitting) return;
    if (statusData?.status === 'RUNNING') {
      setCurrentStep(4);
      return;
    }
    setIsSubmitting(true);
    setSubmissionError(null);

    if (!caseName.trim()) {
      setSubmissionError('Please enter a Case Name in Step 1 before starting processing.');
      setCurrentStep(1);
      setIsSubmitting(false);
      return;
    }

    const finalSourcePath = sourcePath.trim().replace(/^["']|["']$/g, '').trim();
    if (!finalSourcePath) {
      setSubmissionError('Please select an evidence folder or forensic disk image in Step 2 first.');
      setCurrentStep(2);
      setIsSubmitting(false);
      return;
    }

    const cleanTarget = targetStorageDir.trim().replace(/^["']|["']$/g, '').trim();
    if (cleanTarget && isSameOrSubpath(cleanTarget, finalSourcePath)) {
      setSubmissionError(
        'Target Case / Output Folder must not be the same as the Evidence Source path (or a subfolder inside it).'
      );
      setIsSubmitting(false);
      return;
    }

    try {
      const clampedWorkers = FIXED_MAX_WORKERS;
      const outgoingSet = new Set(selectedArtifactIds);
      if (enableYara) outgoingSet.add('artifact_yara_hits');
      else outgoingSet.delete('artifact_yara_hits');
      if (enableStinger) outgoingSet.add('artifact_stinger_hits');
      else outgoingSet.delete('artifact_stinger_hits');
      if (enableOcr) outgoingSet.add('artifact_ocr_results');
      else outgoingSet.delete('artifact_ocr_results');
      if (enableIoc) outgoingSet.add('file_enrichment');
      else outgoingSet.delete('file_enrichment');
      if (enableHindsight) outgoingSet.add('web_hindsight');
      else outgoingSet.delete('web_hindsight');
      const selectedList = Array.from(outgoingSet);

      const req: ProcessCaseRequest = {
        case_name: caseName.trim(),
        source_type: sourceType,
        source_path: finalSourcePath,
        target_dir: cleanTarget || undefined,
        case_number: caseNumber.trim(),
        examiner: examinerName.trim(),
        notes: caseNotes.trim(),
        enable_yara: enableYara,
        enable_ioc: enableIoc,
        enable_ocr: enableOcr,
        enable_stinger: enableStinger,
        enable_hindsight: enableHindsight,
        enable_data_carving: selectedArtifactIds.has('carve_files'),
        enable_bulk_extractor: selectedArtifactIds.has('bulk_extractor'),
        enable_vss: selectedArtifactIds.has('fs_vss'),
        max_workers: clampedWorkers,
        selected_artifacts: selectedList,
        initial_keywords: initialKeywords.map((k) => ({
          keyword: k.keyword,
          is_regex: Boolean(k.is_regex),
          case_sensitive: Boolean(k.case_sensitive),
          category: k.category || 'General',
        })),
        keywords: initialKeywords.map((k) => k.keyword),
        run_async: true,
      };

      const res = await apiClient.processCase(req);
      const initialRunningStatus: CaseStatusResponse = {
        case_id: res.case_id,
        case_name: caseName.trim() || res.case_name || res.case_id,
        status: 'RUNNING',
        progress: 5,
        current_step: 'Initializing forensic evidence pipeline...',
        logs: [],
        total_logs: 0,
      };
      prevStatusRef.current = 'RUNNING';
      setStatusData(initialRunningStatus);
      setActiveCaseId(res.case_id);
      setHasCustomCaseName(true);
      setCurrentStep(4);
      if (onPersistState) {
        onPersistState(
          buildPersistedSnapshot({
            currentStep: 4,
            activeCaseId: res.case_id,
            caseName: caseName.trim() || res.case_name || res.case_id,
            statusData: initialRunningStatus,
            hasCustomCaseName: true,
          }),
          res.case_id
        );
      }
      onCaseCreated(res.case_id);
    } catch (err: unknown) {
      setSubmissionError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsSubmitting(false);
    }
  };

  const logs: ProcessingLog[] = statusData?.logs || [];
  const isNoDataEntry = (l: ProcessingLog): boolean =>
    l.status === 'SUCCESS' && (l.rows_ingested || 0) === 0;
  const filteredLogs = logs.filter((l) => {
    if (hideNoData && isNoDataEntry(l)) return false;
    if (moduleFilter !== 'ALL' && l.status !== moduleFilter) return false;
    if (logSearch) {
      const q = logSearch.toLowerCase();
      return (
        l.module_name.toLowerCase().includes(q) ||
        l.command_executed.toLowerCase().includes(q) ||
        (l.error_message && l.error_message.toLowerCase().includes(q))
      );
    }
    return true;
  });
  const hiddenNoDataCount = logs.filter(isNoDataEntry).length;

  const kpiOk = logs.filter((l) => l.status === 'SUCCESS').length;
  const kpiWarn = logs.filter((l) => l.status === 'WARNING').length;
  const kpiErr = logs.filter((l) => l.status === 'ERROR' || l.status === 'FAILED').length;
  const kpiSkip = logs.filter((l) => l.status === 'SKIPPED').length;
  const kpiRows = logs.reduce((acc, l) => acc + (l.rows_ingested || 0), 0);
  const procStartMs = statusData?.start_time ? Date.parse(statusData.start_time) : NaN;
  const procEndMs = statusData?.end_time ? Date.parse(statusData.end_time) : NaN;
  const procElapsedMs =
    !isNaN(procStartMs) ? (isNaN(procEndMs) ? elapsedNow : procEndMs) - procStartMs : NaN;
  const procElapsedLabel = !isNaN(procElapsedMs) ? formatDurationMs(procElapsedMs) : null;
  const kpiTiles = [
    { icon: CheckCircle2, value: kpiOk, label: 'Modules OK', cls: 'text-emerald-400', chip: 'bg-emerald-400/10' },
    { icon: AlertTriangle, value: kpiWarn, label: 'Warnings', cls: 'text-amber-400', chip: 'bg-amber-400/10' },
    { icon: XCircle, value: kpiErr, label: 'Errors', cls: 'text-rose-400', chip: 'bg-rose-400/10' },
    { icon: MinusCircle, value: kpiSkip, label: 'Skipped', cls: 'text-dim', chip: 'bg-dim/10' },
    { icon: Database, value: kpiRows, label: 'Rows Ingested', cls: 'text-accent', chip: 'bg-accent/10' },
  ];

  const steps = [
    { num: 1, title: 'Case Details', subtitle: 'Case identifiers & acquisition profiles', icon: FileText },
    { num: 2, title: 'Evidence Sources', subtitle: 'Forensic image or folder selection', icon: Disc },
    { num: 3, title: 'Processing Options', subtitle: 'Artifact parsers & IOC keywords', icon: ListChecks },
    { num: 4, title: 'Execution Monitor', subtitle: 'Live job progress & audit logs', icon: Terminal },
  ];

  const activeCategoryObj = ARTIFACT_CATEGORIES_CATALOG.find((c) => c.category === selectedCategory);
  const activeSelectedCount = activeCategoryObj
    ? activeCategoryObj.items.filter((i) => selectedArtifactIds.has(i.id)).length
    : 0;

  const displayCaseName =
    (hasCustomCaseName && caseName.trim()) ||
    (activeCaseId && statusData?.case_id === activeCaseId && statusData?.case_name) ||
    activeCaseId ||
    caseName;

  return (
    <>
      <div className="flex flex-col h-full bg-app text-ink overflow-hidden font-sans select-none">
        <div className="h-12 bg-panel border-b border-line2 px-4 flex items-center justify-between shrink-0 select-none">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-7 h-7 rounded-lg bg-gradient-to-br from-accent to-[#6366f1] flex items-center justify-center shrink-0 shadow-sm">
              <Play className="w-3.5 h-3.5 text-white fill-current" />
            </div>
            <div className="min-w-0">
              <div className="text-sm font-bold text-ink leading-tight truncate">Process Evidence</div>
              <div className="text-[10px] text-dim leading-tight truncate">Acquisition &amp; Ingestion Pipeline</div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                setCurrentStep(4);
                setIsLogDrawerExpanded(true);
              }}
              className="flex items-center gap-1.5 px-2.5 py-1 bg-inset dark:bg-app hover:bg-panel2 dark:hover:bg-panel2 border border-line2 text-ink dark:text-ink/80 rounded-md text-xs font-semibold transition-colors cursor-pointer"
              title="Open Pipeline Execution Monitor & CLI Logs"
            >
              <Terminal className="w-3.5 h-3.5 text-accent" />
              <span>Console / Logs</span>
            </button>

            {/* Single-Click Process Evidence Button available directly in header once source path is selected */}
            {sourcePath.trim() && currentStep !== 4 && (
              <button
                type="button"
                onClick={handleStartProcessing}
                disabled={isSubmitting}
                className="flex items-center gap-1.5 px-3.5 py-1 bg-[#166534] hover:bg-emerald-800 disabled:opacity-50 disabled:cursor-not-allowed text-white rounded-md text-xs font-bold transition-colors shadow-sm cursor-pointer"
              >
                <Play className="w-3.5 h-3.5 fill-current" />
                <span>{isProcessingRunning ? 'View Execution Monitor' : 'Process Evidence Now'}</span>
              </button>
            )}

            {isOpenAsModal && onCloseModal && (
              <button
                onClick={onCloseModal}
                className="p-1 hover:bg-inset dark:hover:bg-panel2 rounded text-dim hover:text-ink transition-colors cursor-pointer"
                title="Close Wizard"
              >
                <X className="w-4 h-4" />
              </button>
            )}
          </div>
        </div>

        <div className="flex-1 flex overflow-hidden">
          <div className="w-60 bg-panel border-r border-line2 flex flex-col shrink-0 select-none p-4">
            <div className="text-[11px] font-bold uppercase tracking-wider text-dim dark:text-dim font-mono">
              Workflow Steps
            </div>

            <div className="relative mt-4">
              <div className="absolute left-[19px] top-4 bottom-4 w-px bg-line2" aria-hidden="true" />
              <div className="space-y-1 relative">
                {steps.map((st) => {
                  const isActive = currentStep === st.num;
                  const isPassed = currentStep > st.num;
                  const IconComp = st.icon;

                  return (
                    <button
                      key={st.num}
                      onClick={() => setCurrentStep(st.num)}
                      className={`relative w-full flex items-center gap-3 p-2 rounded-lg text-left transition-all cursor-pointer border ${
                        isActive
                          ? 'bg-sel border-line2 shadow-[inset_2px_0_0_rgb(var(--c-accent))]'
                          : isPassed
                          ? 'bg-transparent hover:bg-inset/60 dark:hover:bg-inset/60 border-transparent text-ink/80 dark:text-ink/70'
                          : 'bg-transparent hover:bg-inset/40 border-transparent text-dim'
                      }`}
                    >
                      <div
                        className={`w-6 h-6 rounded-full flex items-center justify-center shrink-0 transition-colors ${
                          isActive
                            ? 'bg-btn text-white shadow-sm'
                            : isPassed
                            ? 'bg-panel border border-accent text-accent'
                            : 'bg-inset dark:bg-app text-dim border border-line2'
                        }`}
                      >
                        {isPassed ? (
                          <Check className="w-3.5 h-3.5 stroke-[3]" />
                        ) : (
                          <IconComp className="w-3.5 h-3.5" />
                        )}
                      </div>

                      <div className="min-w-0 flex-1">
                        <div className={`text-xs font-bold leading-tight truncate ${isActive ? 'text-accent' : 'text-ink dark:text-ink/80'}`}>
                          {st.title}
                        </div>
                        <div className="text-[10px] text-dim dark:text-dim truncate leading-tight">
                          {st.subtitle}
                        </div>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="mt-auto pt-4">
              <div className="p-3 bg-inset dark:bg-app border border-line2 rounded-xl text-[11px] space-y-1.5 font-mono">
                <div className="text-[10px] font-bold uppercase tracking-wider text-dim dark:text-dim pb-1 border-b border-line2 mb-1.5">
                  Pipeline Summary
                </div>
                <div className="text-dim dark:text-dim flex justify-between">
                  <span>Target:</span>
                  <span className="text-accent font-bold uppercase truncate max-w-[110px]">
                    {sourceType === 'folder' ? 'Folder' : 'Disk Image'}
                  </span>
                </div>
                <div className="text-dim dark:text-dim flex justify-between">
                  <span>Artifacts:</span>
                  <span className="text-ink font-semibold">{selectedCatalogCount} Selected</span>
                </div>
                <div className="text-dim dark:text-dim flex justify-between">
                  <span>Threads:</span>
                  <span className="text-accent font-bold">{FIXED_MAX_WORKERS} Fixed</span>
                </div>
                <div className="text-dim dark:text-dim flex justify-between">
                  <span>VSS/Carve/BE:</span>
                  <span className="text-ink font-semibold">
                    {[enableVss && 'VSS', enableDataCarving && 'Carve', enableBulkExtractor && 'BE'].filter(Boolean).join('+') || 'Off'}
                  </span>
                </div>
                <div className="text-dim dark:text-dim flex justify-between">
                  <span>Keywords:</span>
                  <span className="text-ink font-semibold">{initialKeywords.length} Staged</span>
                </div>
                <div className="text-dim dark:text-dim flex justify-between">
                  <span>Threat YARA:</span>
                  <span className={enableYara ? 'text-[#166534] dark:text-emerald-400 font-bold' : 'text-slate-400'}>{enableYara ? 'Enabled' : 'Off'}</span>
                </div>
                <div className="text-dim dark:text-dim flex justify-between">
                  <span>Optical OCR:</span>
                  <span className={enableOcr ? 'text-[#166534] dark:text-emerald-400 font-bold' : 'text-slate-400'}>{enableOcr ? 'Enabled' : 'Off'}</span>
                </div>
              </div>
            </div>
          </div>

          <div className="flex-1 flex flex-col overflow-hidden bg-app">
            {submissionError && currentStep !== 4 && (
              <div className="mx-8 mt-4 p-2.5 badge-status-error text-xs flex items-center justify-between gap-2 rounded shrink-0">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0 text-[#991b1b] dark:text-red-400" />
                  <span>{submissionError}</span>
                </div>
                <button type="button" onClick={() => setSubmissionError(null)} className="p-0.5 hover:opacity-80 cursor-pointer">
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            )}
            {currentStep === 1 && (
              <div className="flex-1 overflow-y-auto p-8 max-w-4xl space-y-6">
                <div>
                  <h2 className="text-lg font-bold text-ink flex items-center gap-2">
                    <FileText className="w-5 h-5 text-accent" />
                    <span>Case Details & DFIR Acquisition Profile</span>
                  </h2>
                  <p className="text-xs text-dim dark:text-dim mt-1">
                    Configure forensic case identifiers, examiner metadata, and select pre-tuned investigative profiles.
                  </p>
                </div>

                <div className="space-y-2">
                  <label className="text-xs font-semibold uppercase tracking-wider text-dim dark:text-dim font-mono">
                    Quick Investigative Presets
                  </label>
                  <div className="grid grid-cols-3 content-start auto-rows-max items-start gap-3">
                    <button
                      type="button"
                      onClick={() => applyPreset('quick')}
                      className={`relative p-3 pr-8 bg-panel hover:bg-panel2 border rounded-xl text-left transition-all cursor-pointer group shadow-2xs ${
                        selectedPreset === 'quick'
                          ? 'border-accent ring-2 ring-accent/25'
                          : 'border-line2 hover:border-accent dark:hover:border-accent'
                      }`}
                    >
                      {selectedPreset === 'quick' && (
                        <span className="absolute top-2.5 right-2.5 w-4 h-4 rounded-full bg-accent flex items-center justify-center">
                          <Check className="w-2.5 h-2.5 text-white stroke-[3.5]" />
                        </span>
                      )}
                      <div className="flex items-center gap-2">
                        <span className="w-6 h-6 rounded-md bg-inset dark:bg-app border border-line2 group-hover:bg-sel flex items-center justify-center shrink-0 transition-colors">
                          <Zap className="w-3.5 h-3.5 text-accent" />
                        </span>
                        <span className="text-xs font-bold text-ink group-hover:text-accent dark:group-hover:text-accent">
                          Quick Triage
                        </span>
                      </div>
                      <div className="text-[11px] text-dim dark:text-dim mt-1.5">
                        Event Logs, Prefetch, LNK, USB, Browser History, RECmd &amp; AutoRuns. Skips heavy VSS/Carving/BE.
                      </div>
                    </button>

                    <button
                      type="button"
                      onClick={() => applyPreset('comprehensive')}
                      className={`relative p-3 pr-8 bg-panel hover:bg-panel2 border rounded-xl text-left transition-all cursor-pointer group shadow-2xs ${
                        selectedPreset === 'comprehensive'
                          ? 'border-accent ring-2 ring-accent/25'
                          : 'border-line2 hover:border-accent dark:hover:border-accent'
                      }`}
                    >
                      {selectedPreset === 'comprehensive' && (
                        <span className="absolute top-2.5 right-2.5 w-4 h-4 rounded-full bg-accent flex items-center justify-center">
                          <Check className="w-2.5 h-2.5 text-white stroke-[3.5]" />
                        </span>
                      )}
                      <div className="flex items-center gap-2">
                        <span className="w-6 h-6 rounded-md bg-inset dark:bg-app border border-line2 group-hover:bg-sel flex items-center justify-center shrink-0 transition-colors">
                          <Cpu className="w-3.5 h-3.5 text-accent" />
                        </span>
                        <span className="text-xs font-bold text-ink group-hover:text-accent dark:group-hover:text-accent">
                          Comprehensive IR
                        </span>
                      </div>
                      <div className="text-[11px] text-dim dark:text-ink/80 mt-1.5">
                        All 42 options: 16 EZ Tools, SQLECmd, VSS, Data Carving, Bulk Extractor, Browsers, YARA-X, Stinger &amp; OCR.
                      </div>
                    </button>

                    <button
                      type="button"
                      onClick={() => applyPreset('malware')}
                      className={`relative p-3 pr-8 bg-panel hover:bg-panel2 border rounded-xl text-left transition-all cursor-pointer group shadow-2xs ${
                        selectedPreset === 'malware'
                          ? 'border-accent ring-2 ring-accent/25'
                          : 'border-line2 hover:border-accent dark:hover:border-accent'
                      }`}
                    >
                      {selectedPreset === 'malware' && (
                        <span className="absolute top-2.5 right-2.5 w-4 h-4 rounded-full bg-accent flex items-center justify-center">
                          <Check className="w-2.5 h-2.5 text-white stroke-[3.5]" />
                        </span>
                      )}
                      <div className="flex items-center gap-2">
                        <span className="w-6 h-6 rounded-md bg-inset dark:bg-app border border-line2 group-hover:bg-sel flex items-center justify-center shrink-0 transition-colors">
                          <Shield className="w-3.5 h-3.5 text-accent" />
                        </span>
                        <span className="text-xs font-bold text-ink group-hover:text-accent dark:group-hover:text-accent">
                          Threat Hunting
                        </span>
                      </div>
                      <div className="text-[11px] text-dim dark:text-dim mt-1.5">
                        YARA-X, Trellix Stinger, Bulk Extractor IOCs, Hindsight, BAM/DAM, Tasks &amp; Registry persistence.
                      </div>
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-2 content-start auto-rows-max items-start gap-4">
                  <div className="space-y-1.5">
                    <label className="text-xs font-semibold text-ink dark:text-ink/80">Case Name / Directory Stem *</label>
                    <input
                      type="text"
                      value={caseName}
                      onChange={(e) => {
                        setHasCustomCaseName(true);
                        setCaseName(e.target.value);
                      }}
                      placeholder="e.g. Incident_20261031_01"
                      className="w-full bg-inset dark:bg-app border border-line2 rounded-lg px-3 py-2 text-xs text-ink font-mono focus:border-accent focus:ring-2 focus:ring-accent/20 focus:outline-none transition-colors"
                      required
                    />
                  </div>

                  <div className="space-y-1.5">
                    <label className="text-xs font-semibold text-ink dark:text-ink/80">Case Number / Incident Ticket</label>
                    <input
                      type="text"
                      value={caseNumber}
                      onChange={(e) => setCaseNumber(e.target.value)}
                      placeholder="e.g. DFIR-2026-0891"
                      className="w-full bg-inset dark:bg-app border border-line2 rounded-lg px-3 py-2 text-xs text-ink font-mono focus:border-accent focus:ring-2 focus:ring-accent/20 focus:outline-none transition-colors"
                    />
                  </div>

                  <div className="space-y-1.5">
                    <label className="text-xs font-semibold text-ink dark:text-ink/80">Primary Examiner</label>
                    <input
                      type="text"
                      value={examinerName}
                      onChange={(e) => setExaminerName(e.target.value)}
                      placeholder="e.g. Senior DFIR Specialist"
                      className="w-full bg-inset dark:bg-app border border-line2 rounded-lg px-3 py-2 text-xs text-ink font-mono focus:border-accent focus:ring-2 focus:ring-accent/20 focus:outline-none transition-colors"
                    />
                  </div>

                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between">
                      <label className="text-xs font-semibold text-ink dark:text-ink/80">Target Case / Output Folder</label>
                      <button
                        type="button"
                        onClick={() => openInAppBrowser('storage', 'folder')}
                        className="flex items-center gap-1.5 px-2.5 py-0.5 bg-btn hover:bg-btnh text-white rounded text-[11px] font-semibold transition-colors cursor-pointer shadow-2xs"
                      >
                        <FolderOpen className="w-3.5 h-3.5" />
                        <span>Browse Folder...</span>
                      </button>
                    </div>
                    <input
                      type="text"
                      value={targetStorageDir}
                      onChange={(e) => setTargetStorageDir(e.target.value.replace(/^["']|["']$/g, ''))}
                      placeholder="Optional — defaults to isolated WFT Cases folder (CASES_DIR/<case_id>)"
                      className={`w-full bg-inset dark:bg-app border rounded-lg px-3 py-2 text-xs text-ink font-mono focus:outline-none focus:ring-2 transition-colors ${
                        isTargetSameAsSource
                          ? 'border-red-500 focus:border-red-600 focus:ring-red-500/20'
                          : 'border-line2 focus:border-accent focus:ring-accent/20'
                      }`}
                    />
                    {isTargetSameAsSource && (
                      <p className="text-[11px] text-[#991b1b] dark:text-red-400 font-semibold">
                        Target Case / Output Folder must not be the same as the Evidence Source path.
                      </p>
                    )}
                  </div>

                  <div className="col-span-2 space-y-1.5">
                    <label className="text-xs font-semibold text-ink dark:text-ink/80">Case Notes / Forensic Scope</label>
                    <textarea
                      rows={2}
                      value={caseNotes}
                      onChange={(e) => setCaseNotes(e.target.value)}
                      placeholder="Provide evidence intake context, suspected malware beacons, user accounts of interest, etc."
                      className="w-full bg-inset dark:bg-app border border-line2 rounded-lg px-3 py-2 text-xs text-ink font-mono focus:border-accent focus:ring-2 focus:ring-accent/20 focus:outline-none transition-colors"
                    />
                  </div>
                </div>
              </div>
            )}

            {currentStep === 2 && (
              <div className="flex-1 overflow-y-auto p-8 max-w-4xl space-y-6">
                <div>
                  <h2 className="text-lg font-bold text-ink flex items-center gap-2">
                    <Disc className="w-5 h-5 text-accent" />
                    <span>Evidence Source Selection</span>
                  </h2>
                  <p className="text-xs text-dim dark:text-dim mt-1">
                    Select an evidence folder/directory or a forensic disk image (.E01, .VHDX, .RAW), then click <strong>Process Evidence</strong> below to start immediately.
                  </p>
                </div>

                <div className="space-y-4 p-5 bg-panel border border-line2 rounded-xl shadow-sm">
                  <div className="flex flex-wrap items-center gap-3 pt-1">
                    <button
                      type="button"
                      onClick={() => {
                        setSourceType('folder');
                        openInAppBrowser('evidence', 'folder');
                      }}
                      className="flex items-center gap-2 px-4 py-2 bg-btn hover:bg-btnh text-white rounded-md text-xs font-bold transition-all shadow-sm cursor-pointer"
                    >
                      <FolderOpen className="w-4 h-4" />
                      <span>Browse Folder...</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        setSourceType('image');
                        openInAppBrowser('evidence', 'file');
                      }}
                      className="flex items-center gap-2 px-4 py-2 bg-panel dark:bg-app hover:bg-panel2 border border-line2 text-ink rounded-md text-xs font-bold transition-all shadow-sm cursor-pointer"
                    >
                      <Disc className="w-4 h-4 text-accent" />
                      <span>Browse Disk Image...</span>
                    </button>
                  </div>

                  <div className="space-y-2 pt-1">
                    <div className="flex items-center justify-between">
                      <label className="text-xs font-semibold text-ink dark:text-ink/80">
                        Evidence Path:
                      </label>
                      {isValidatingPath && (
                        <span className="text-[11px] text-accent flex items-center gap-1 font-mono">
                          <RefreshCw className="w-3 h-3 animate-spin" />
                          <span>Validating source on disk...</span>
                        </span>
                      )}
                    </div>

                    <input
                      type="text"
                      value={sourcePath}
                      onChange={(e) => {
                        const val = e.target.value.replace(/^["']|["']$/g, '');
                        setSourcePath(val);
                      }}
                      placeholder="e.g. C:\Evidence\TriageFolder or D:\Forensics\evidence_disk.E01"
                      className="w-full bg-inset dark:bg-app border border-line2 rounded-lg px-3 py-2 text-xs text-ink font-mono focus:border-accent focus:ring-2 focus:ring-accent/20 focus:outline-none transition-colors"
                    />

                    {isTargetSameAsSource && (
                      <div className="p-2.5 rounded-lg badge-status-error text-xs flex items-center gap-2 font-mono">
                        <AlertTriangle className="w-4 h-4 shrink-0" />
                        <span>Target Case / Output Folder must not be the same as the Evidence Source path.</span>
                      </div>
                    )}

                    {pathValidation && pathValidation.valid && (
                      <div className="p-3 rounded-lg badge-status-success text-xs flex items-center justify-between font-mono">
                        <div className="flex items-center gap-2.5">
                          <CheckCircle2 className="w-5 h-5 shrink-0" />
                          <div>
                            <span className="font-bold">
                              {pathValidation.is_dir
                                ? '✓ Valid Evidence Folder Verified on Disk'
                                : '✓ Valid Disk Image Verified on Disk'}
                            </span>
                            <span className="text-[11px] block mt-0.5 opacity-90">
                              {pathValidation.detected_type} {pathValidation.formatted_size ? `• File Size: ${pathValidation.formatted_size}` : ''}
                            </span>
                          </div>
                        </div>
                        <span className="text-[10px] px-2 py-0.5 rounded border font-semibold uppercase tracking-wider">
                          VERIFIED
                        </span>
                      </div>
                    )}

                    {pathValidation && !pathValidation.valid && sourcePath.trim() && (
                      <div className="p-2.5 rounded-lg badge-status-error text-xs flex items-center gap-2.5 font-mono">
                        <XCircle className="w-4 h-4 shrink-0" />
                        <div>
                          <span className="font-bold">Path not found on disk</span>
                          <span className="text-[11px] block mt-0.5 opacity-90">
                            {pathValidation.error || 'Ensure the file or folder exists and is accessible.'}
                          </span>
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}

            {currentStep === 3 && (
              <div className="flex-1 flex flex-col overflow-hidden">
                <div className="p-3 px-4 border-b border-line bg-panel flex items-center justify-between shrink-0">
                  <div className="flex items-center gap-4">
                    <div>
                      <h2 className="text-base font-bold text-ink flex items-center gap-2">
                        <ListChecks className="w-5 h-5 text-accent" />
                        <span>Processing Options & Artifacts</span>
                      </h2>
                    </div>

                    <div className="flex items-center gap-1 bg-inset dark:bg-app p-0.5 rounded-lg border border-line2">
                      <button
                        type="button"
                        onClick={() => setStep3SubTab('artifacts')}
                        className={`flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-semibold transition-colors cursor-pointer ${
                          step3SubTab === 'artifacts'
                            ? 'bg-panel text-accent shadow-sm'
                            : 'text-dim dark:text-dim hover:text-ink'
                        }`}
                      >
                        <ListChecks className="w-3.5 h-3.5" />
                        <span>Artifact Selection ({selectedCatalogCount})</span>
                      </button>

                      <button
                        type="button"
                        onClick={() => setStep3SubTab('keywords')}
                        className={`flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-semibold transition-colors cursor-pointer ${
                          step3SubTab === 'keywords'
                            ? 'bg-panel text-accent shadow-sm'
                            : 'text-dim dark:text-dim hover:text-ink'
                        }`}
                      >
                        <Hash className="w-3.5 h-3.5" />
                        <span>Keyword Lists to Search ({initialKeywords.length})</span>
                      </button>
                    </div>
                  </div>

                  {step3SubTab === 'artifacts' && (
                    <div className="flex items-center gap-3">
                      <button
                        type="button"
                        onClick={() => toggleAllGlobally(true)}
                        className="px-2.5 py-1 text-xs rounded-md bg-inset dark:bg-app hover:bg-panel2 dark:hover:bg-panel2 text-ink dark:text-ink/80 border border-line2 transition-colors cursor-pointer"
                      >
                        Select All
                      </button>
                      <button
                        type="button"
                        onClick={() => toggleAllGlobally(false)}
                        className="px-2.5 py-1 text-xs rounded-md bg-inset dark:bg-app hover:bg-panel2 dark:hover:bg-panel2 text-ink dark:text-ink/80 border border-line2 transition-colors cursor-pointer"
                      >
                        Deselect All
                      </button>
                    </div>
                  )}
                </div>

                {step3SubTab === 'keywords' ? (
                  <div className="flex-1 overflow-hidden p-4 bg-app">
                    <div className="h-full border border-line2 rounded-xl overflow-hidden bg-panel shadow-sm flex flex-col">
                      <KeywordManager
                        caseId=""
                        localStagingMode={true}
                        stagedKeywords={initialKeywords}
                        onStagedKeywordsChange={setInitialKeywords}
                        isModal={false}
                      />
                    </div>
                  </div>
                ) : (
                  <div ref={step3ContainerRef} className="flex-1 flex overflow-hidden relative">
                    <div
                      style={{ width: `${step3Left.width}px` }}
                      className="bg-panel border-r border-line overflow-y-auto p-2 space-y-1 select-none shrink-0"
                    >
                      {ARTIFACT_CATEGORIES_CATALOG.map((cat) => {
                        const isSelected = selectedCategory === cat.category;
                        const catSelectedCount = cat.items.filter((i) => selectedArtifactIds.has(i.id)).length;
                        const totalInCat = cat.items.length;

                        return (
                          <button
                            key={cat.category}
                            type="button"
                            onClick={() => setSelectedCategory(cat.category)}
                            className={`w-full p-2 rounded-lg flex items-center justify-between text-left transition-colors cursor-pointer border ${
                              isSelected
                                ? 'bg-sel text-ink font-bold border-line2 shadow-[inset_2px_0_0_rgb(var(--c-accent))]'
                                : 'text-[#0f172a] dark:text-ink/80 hover:bg-inset dark:hover:bg-panel2 border-transparent'
                            }`}
                          >
                            <span className="text-xs truncate">{cat.category}</span>
                            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded-md border border-line2 bg-inset dark:bg-app">
                              {catSelectedCount}/{totalInCat}
                            </span>
                          </button>
                        );
                      })}
                    </div>

                    <ResizeHandle
                      orientation="vertical"
                      onMouseDown={step3Left.handleMouseDown}
                      onDoubleClick={step3Left.resetWidth}
                      isDragging={step3Left.isDragging}
                    />

                    <div className="flex-1 overflow-y-auto p-6 bg-app space-y-4 min-w-0">
                      {/* Hidden DOM inputs keeping catalog checkboxes accessible for unselected categories */}
                      {selectedCategory !== 'Recovery, Carving & Bulk Extractor' && (
                        <div className="hidden" aria-hidden="true" style={{ display: 'none' }}>
                          {ARTIFACT_CATEGORIES_CATALOG.find((c) => c.category === 'Recovery, Carving & Bulk Extractor')?.items.map((item) => {
                            const isChecked = selectedArtifactIds.has(item.id);
                            return (
                              <input
                                key={item.id}
                                type="checkbox"
                                data-testid={`artifact-checkbox-${item.id}`}
                                checked={isChecked}
                                onChange={() => toggleArtifact(item.id)}
                                className="hidden"
                              />
                            );
                          })}
                        </div>
                      )}
                      {selectedCategory !== 'Malware & Threat Hunting' && (
                        <div className="hidden" aria-hidden="true" style={{ display: 'none' }}>
                          {ARTIFACT_CATEGORIES_CATALOG.find((c) => c.category === 'Malware & Threat Hunting')?.items.map((item) => {
                            const isChecked = selectedArtifactIds.has(item.id);
                            return (
                              <input
                                key={item.id}
                                type="checkbox"
                                data-testid={`artifact-checkbox-${item.id}`}
                                checked={isChecked}
                                onChange={() => toggleArtifact(item.id)}
                                className="hidden"
                              />
                            );
                          })}
                        </div>
                      )}

                      {activeCategoryObj && (
                        <>
                          <div className="flex items-center justify-between border-b border-line pb-3">
                            <div>
                              <h3 className="text-sm font-bold text-ink">{activeCategoryObj.category}</h3>
                              <span className="text-xs text-dim font-mono">
                                {activeSelectedCount} of {activeCategoryObj.items.length} artifacts active
                              </span>
                            </div>

                            <div className="flex items-center gap-2">
                              <button
                                type="button"
                                onClick={() => toggleCategoryAll(activeCategoryObj.category, true)}
                                className="text-[11px] text-accent hover:underline cursor-pointer font-semibold"
                              >
                                Select Category
                              </button>
                              <span className="text-slate-300 dark:text-dim/60">|</span>
                              <button
                                type="button"
                                onClick={() => toggleCategoryAll(activeCategoryObj.category, false)}
                                className="text-[11px] text-dim hover:underline cursor-pointer"
                              >
                                Deselect Category
                              </button>
                            </div>
                          </div>

                          <div className="space-y-2">
                            {activeCategoryObj.items.map((item) => {
                              const isChecked = selectedArtifactIds.has(item.id);
                              return (
                                <label
                                  key={item.id}
                                  className={`p-3 rounded-xl border flex items-start gap-3 cursor-pointer select-none transition-colors ${
                                    isChecked
                                      ? 'bg-sel border-line2'
                                      : 'bg-white/60 dark:bg-panel/60 border-line2 text-dim'
                                  }`}
                                >
                                  <input
                                    type="checkbox"
                                    data-testid={`artifact-checkbox-${item.id}`}
                                    checked={isChecked}
                                    onChange={() => toggleArtifact(item.id)}
                                    className="mt-0.5 w-4 h-4 accent-indigo-500 rounded cursor-pointer shrink-0"
                                  />
                                  <div className="flex-1 min-w-0">
                                    <div className="flex items-center gap-2">
                                      <span className={`text-xs font-bold ${isChecked ? 'text-ink' : 'text-dim'}`}>
                                        {item.name}
                                      </span>
                                      <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-inset dark:bg-app text-accent border border-line">
                                        {item.tool}
                                      </span>
                                    </div>
                                    <p className="text-[11px] text-dim dark:text-dim mt-0.5 leading-snug">{item.desc}</p>
                                  </div>
                                </label>
                              );
                            })}
                          </div>
                        </>
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}

            {currentStep === 4 && (
              <div className="flex-1 flex flex-col overflow-hidden p-6 space-y-4">
                <div className="p-4 bg-panel border border-line2 rounded-xl space-y-3 shadow-sm">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex items-center gap-3 min-w-0">
                      <div
                        className={`w-10 h-10 rounded-xl flex items-center justify-center shrink-0 border ${
                          statusData?.status === 'RUNNING'
                            ? 'bg-accent/10 border-accent/30 text-accent'
                            : isProcessingCompleted
                            ? 'bg-emerald-400/10 border-emerald-400/30 text-emerald-400'
                            : statusData?.status === 'FAILED' || statusData?.status === 'ERROR'
                            ? 'bg-rose-400/10 border-rose-400/30 text-rose-400'
                            : 'bg-inset dark:bg-app border-line2 text-dim'
                        }`}
                      >
                        {statusData?.status === 'RUNNING' ? (
                          <RefreshCw className="w-5 h-5 animate-spin" />
                        ) : isProcessingCompleted ? (
                          <CheckCircle2 className="w-5 h-5" />
                        ) : statusData?.status === 'FAILED' || statusData?.status === 'ERROR' ? (
                          <XCircle className="w-5 h-5" />
                        ) : (
                          <Terminal className="w-5 h-5" />
                        )}
                      </div>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2.5">
                          <span
                            data-testid="processing-case-name"
                            className="text-base font-bold text-ink truncate"
                          >
                            {displayCaseName}
                          </span>
                          <span
                            data-testid="processing-status-badge"
                            className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold uppercase shrink-0 ${
                              statusData?.status === 'SUCCESS' || statusData?.status === 'COMPLETED'
                                ? 'badge-status-success'
                                : statusData?.status === 'RUNNING'
                                ? 'badge-status-running'
                                : statusData?.status === 'FAILED' || statusData?.status === 'ERROR'
                                ? 'badge-status-error'
                                : 'badge-status-neutral'
                            }`}
                          >
                            {statusData?.status || 'IDLE'}
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 mt-1 text-[11px] font-mono text-dim dark:text-dim">
                          {caseNumber && <span>Ticket: {caseNumber}</span>}
                          {examinerName && <span>Examiner: {examinerName}</span>}
                          {sourcePath && (
                            <span className="truncate max-w-[380px]" title={sourcePath}>
                              Source: {sourcePath}
                            </span>
                          )}
                          <span>Threads: {FIXED_MAX_WORKERS} (Fixed)</span>
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      {!isProcessingRunning && (
                        <button
                          type="button"
                          onClick={handleStartProcessing}
                          disabled={isSubmitting}
                          className="px-3.5 py-1.5 bg-btn hover:bg-btnh disabled:opacity-50 text-white rounded-md text-xs font-semibold flex items-center gap-1.5 shadow-sm transition-colors cursor-pointer"
                        >
                          <RefreshCw className="w-3.5 h-3.5" />
                          <span>Re-Run Pipeline</span>
                        </button>
                      )}
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between gap-3 text-xs font-mono">
                      <span className="truncate text-dim dark:text-dim">
                        {statusData?.current_step ||
                          (isProcessingRunning ? 'Processing evidence...' : 'Ready to process evidence')}
                      </span>
                      <span className="flex items-center gap-2 shrink-0">
                        {procElapsedLabel && (
                          <span
                            className="px-2 py-0.5 rounded-md bg-inset dark:bg-app border border-line2 text-[10px] text-dim"
                            title={
                              isNaN(procEndMs)
                                ? 'Time elapsed since pipeline start'
                                : 'Total pipeline run time'
                            }
                          >
                            {isNaN(procEndMs) ? 'Elapsed' : 'Total'}: {procElapsedLabel}
                          </span>
                        )}
                        <span className="text-base font-bold text-accent tabular-nums">
                          {statusData?.progress || 0}%
                        </span>
                      </span>
                    </div>

                    <div
                      className="procbar"
                      role="progressbar"
                      aria-valuemin={0}
                      aria-valuemax={100}
                      aria-valuenow={statusData?.progress || 0}
                    >
                      <div
                        className={`procbar-fill ${
                          statusData?.status === 'FAILED' || statusData?.status === 'ERROR'
                            ? 'is-failed'
                            : isProcessingCompleted
                            ? 'is-success'
                            : isProcessingRunning
                            ? 'is-running'
                            : ''
                        }`}
                        style={{ width: `${statusData?.progress || 0}%` }}
                      />
                      <div className="procbar-notch" style={{ left: '25%' }} />
                      <div className="procbar-notch" style={{ left: '50%' }} />
                      <div className="procbar-notch" style={{ left: '75%' }} />
                    </div>
                  </div>

                  {(submissionError || statusData?.error) && (
                    <div className="p-2.5 rounded-lg badge-status-error text-xs flex items-center gap-2">
                      <AlertTriangle className="w-4 h-4 shrink-0 text-[#991b1b] dark:text-red-400" />
                      <span>{submissionError || statusData?.error}</span>
                    </div>
                  )}
                </div>

                <div className="grid grid-cols-3 lg:grid-cols-5 gap-3 shrink-0">
                  {kpiTiles.map((t) => (
                    <div
                      key={t.label}
                      className="flex items-center gap-2.5 p-2.5 bg-panel border border-line2 rounded-xl shadow-sm"
                    >
                      <span className={`w-8 h-8 rounded-lg ${t.chip} flex items-center justify-center shrink-0`}>
                        <t.icon className={`w-4 h-4 ${t.cls}`} />
                      </span>
                      <div className="min-w-0">
                        <div className={`text-sm font-bold tabular-nums leading-tight ${t.cls}`}>
                          {t.value.toLocaleString()}
                        </div>
                        <div className="text-[10px] text-dim uppercase tracking-wide truncate">
                          {t.label}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>

                <div className="flex-1 flex flex-col bg-panel border border-line2 rounded-xl overflow-hidden shadow-sm min-h-0">
                  <div className="h-10 px-3 border-b border-line2 bg-inset/60 dark:bg-app/60 flex items-center justify-between shrink-0">
                    <div className="flex items-center gap-2 text-xs font-bold text-ink uppercase font-mono">
                      <Activity className="w-4 h-4 text-accent" />
                      <span>Module Execution Status Table</span>
                      <span className="text-dim font-normal">({filteredLogs.length} events logged{hideNoData && hiddenNoDataCount > 0 ? `, ${hiddenNoDataCount} no-data hidden` : ''})</span>
                    </div>

                    <div className="flex items-center gap-2">
                      <div className="relative">
                        <Search className="w-3 h-3 absolute left-2.5 top-2.5 text-slate-400" />
                        <input
                          type="text"
                          value={logSearch}
                          onChange={(e) => setLogSearch(e.target.value)}
                          placeholder="Search module logs..."
                          className="bg-panel dark:bg-app border border-line2 text-ink text-xs rounded-md pl-8 pr-3 py-1 font-mono focus:outline-none focus:border-accent focus:ring-2 focus:ring-accent/20 w-48 transition-colors"
                        />
                      </div>

                      <select
                        value={moduleFilter}
                        onChange={(e) => setModuleFilter(e.target.value)}
                        className="bg-panel dark:bg-app border border-line2 text-ink text-xs rounded-md px-2.5 py-1 font-mono focus:outline-none focus:border-accent cursor-pointer"
                      >
                        <option value="ALL">All Status</option>
                        <option value="SUCCESS">Success Only</option>
                        <option value="WARNING">Warnings Only</option>
                        <option value="ERROR">Errors Only</option>
                        <option value="SKIPPED">Skipped Only</option>
                      </select>

                      <label
                        className="flex items-center gap-1.5 text-[11px] text-dim cursor-pointer select-none whitespace-nowrap"
                        title="Hide SUCCESS rows that ingested 0 rows — they mean 'nothing found for this module on this evidence', which is normal, not an error."
                      >
                        <input
                          type="checkbox"
                          checked={hideNoData}
                          onChange={(e) => setHideNoData(e.target.checked)}
                          className="cursor-pointer accent-sky-600"
                        />
                        Hide no-data
                      </label>

                      <button
                        type="button"
                        onClick={() => setIsLogDrawerExpanded(!isLogDrawerExpanded)}
                        className="px-2.5 py-1 rounded-md bg-panel dark:bg-app hover:bg-panel2 text-ink dark:text-ink/80 border border-line2 text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
                        title={isLogDrawerExpanded ? 'Collapse CLI Drawer' : 'Expand CLI Drawer'}
                      >
                        <Terminal className="w-3.5 h-3.5" />
                        <span>Console / Logs</span>
                      </button>
                    </div>
                  </div>

                  <div className="flex-1 overflow-y-auto">
                    {filteredLogs.length === 0 ? (
                      <div className="p-8 text-center text-dim text-xs italic">
                        {logs.length > 0
                          ? 'No module logs match the current search or status filter.'
                          : isProcessingRunning
                          ? 'Executing pipeline modules... Logs will appear here live.'
                          : 'No execution logs recorded for this case yet.'}
                      </div>
                    ) : (
                      <table className="w-full text-left text-xs border-collapse">
                        <thead className="bg-inset text-dim dark:text-dim text-[11px] font-mono sticky top-0 border-b border-line2 select-none">
                          <tr>
                            {[
                              { key: 'module_name', label: 'Module / Tool' },
                              { key: 'command_executed', label: 'Command Executed' },
                              { key: 'status', label: 'Status' },
                              { key: 'duration_ms', label: 'Duration' },
                              { key: 'rows_ingested', label: 'Rows Ingested' },
                              { key: 'timestamp_utc', label: `Timestamp (${displayTz.toUpperCase()})` },
                            ].map((col) => (
                              <th key={col.key} className="py-2 px-3 font-semibold">
                                <div className="flex items-center justify-between gap-1">
                                  <span className="truncate">{col.label}</span>
                                  <ColumnFilterButton
                                    columnKey={col.key}
                                    label={col.label}
                                    isActive={Boolean(logColFilters[col.key]?.length)}
                                    onOpen={(k, e) => openLogColFilter(k, col.label, e)}
                                  />
                                </div>
                              </th>
                            ))}
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-line font-sans">
                          {applyLocalColumnFilters(filteredLogs, logColFilters, logColGetters).map((log) => (
                            <tr key={log.log_id} className="hover:bg-panel2/50 transition-colors">
                              <td className="py-2 px-3 font-mono font-bold text-ink">
                                {log.module_name}
                              </td>
                              <td className="py-2 px-3 font-mono text-dim dark:text-dim max-w-xs">
                                <div
                                  className="truncate"
                                  title={log.command_executed}
                                >
                                  {log.command_executed.length > 160
                                    ? `${log.command_executed.slice(0, 160)}…`
                                    : log.command_executed}
                                </div>
                                {log.error_message && (
                                  <div
                                    className="text-[10px] text-[#991b1b] dark:text-red-400 truncate mt-0.5"
                                    title={log.error_message}
                                  >
                                    {log.error_message}
                                  </div>
                                )}
                              </td>
                              <td className="py-2 px-3">
                                <span
                                  title={
                                    log.status === 'SUCCESS' && (log.rows_ingested || 0) === 0
                                      ? 'Completed but ingested 0 rows — nothing found on this evidence. Normal, not an error.'
                                      : undefined
                                  }
                                  className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold uppercase ${
                                    log.status === 'SUCCESS' && (log.rows_ingested || 0) === 0
                                      ? 'bg-slate-100 dark:bg-slate-900/60 text-slate-500 dark:text-slate-400 border border-slate-300 dark:border-slate-700'
                                      : log.status === 'SUCCESS'
                                      ? 'badge-status-success'
                                      : log.status === 'ERROR' || log.status === 'FAILED'
                                      ? 'badge-status-error'
                                      : log.status === 'WARNING'
                                      ? 'bg-amber-100 dark:bg-amber-950/60 text-amber-800 dark:text-amber-300 border border-amber-300 dark:border-amber-800'
                                      : log.status === 'SKIPPED'
                                      ? 'badge-status-neutral'
                                      : 'badge-status-running'
                                  }`}
                                >
                                  {log.status === 'SUCCESS' && (log.rows_ingested || 0) === 0
                                    ? 'OK · NO DATA'
                                    : log.status}
                                </span>
                              </td>
                              <td className="py-2 px-3 font-mono text-ink dark:text-ink/80">
                                {formatDurationMs(log.duration_ms)}
                              </td>
                              <td
                                className={`py-2 px-3 font-mono ${
                                  log.rows_ingested ? 'font-bold text-accent' : 'text-dim dark:text-dim'
                                }`}
                              >
                                {log.rows_ingested.toLocaleString()}
                              </td>
                              <td className="py-2 px-3 font-mono text-dim text-[11px]">
                                {log.timestamp_utc ? formatArtifactTimestamp(log.timestamp_utc).slice(11) : ''}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>

                  {isLogDrawerExpanded && (
                    <div className="h-48 border-t border-line2 bg-app p-3 font-mono text-xs overflow-y-auto space-y-1">
                      <div className="sticky top-0 bg-app text-dim dark:text-dim text-[11px] font-bold uppercase pb-1 border-b border-line2 flex justify-between">
                        <span>Subprocess Terminal Output</span>
                        <span>Exit Codes &amp; Diagnostics</span>
                      </div>
                      {filteredLogs.map((l) => (
                        <div key={l.log_id} className="text-dim dark:text-dim pt-0.5">
                          <span className="text-accent">[{l.module_name}]</span>{' '}
                          <span className="text-ink dark:text-ink">$ {l.command_executed}</span>{' '}
                          <span className={l.exit_code === 0 ? 'text-emerald-400' : 'text-rose-400'}>
                            (Exit: {l.exit_code}, {l.duration_ms}ms)
                          </span>
                          {l.error_message && (
                            <div className="text-rose-400 pl-4">STDERR: {l.error_message}</div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
                {activeLogColFilter && (
                  <ColumnFilterPopover
                    columnName={activeLogColFilter.colKey}
                    displayLabel={activeLogColFilter.label}
                    localItems={buildDistinctItems(filteredLogs, logColGetters[activeLogColFilter.colKey] || (() => ''))}
                    currentFilterValues={logColFilters[activeLogColFilter.colKey]}
                    onApplyFilter={(col, vals) =>
                      setLogColFilters((prev) => ({ ...prev, [col]: vals.map((v) => String(v ?? '')) }))
                    }
                    onClearFilter={(col) =>
                      setLogColFilters((prev) => {
                        const next = { ...prev };
                        delete next[col];
                        return next;
                      })
                    }
                    onClose={() => setActiveLogColFilter(null)}
                    position={activeLogColFilter.position}
                  />
                )}
              </div>
            )}

            {/* Bottom Navigation Footer: Single-Click "Process Evidence" starts immediately without an extra confirmation step */}
            <div className="h-12 bg-panel border-t border-line2 px-4 flex items-center justify-between shrink-0 select-none">
              <div>
                {currentStep > 1 && (
                  <button
                    type="button"
                    onClick={() => setCurrentStep((prev) => Math.max(1, prev - 1))}
                    className="px-4 py-1.5 rounded-md bg-panel dark:bg-app hover:bg-panel2 dark:hover:bg-panel2 text-ink dark:text-ink/80 border border-line2 text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <ArrowLeft className="w-3.5 h-3.5" />
                    <span>Back</span>
                  </button>
                )}
              </div>

              <div className="flex items-center gap-3">
                {currentStep < 3 && (
                  <button
                    type="button"
                    onClick={() => setCurrentStep((prev) => Math.min(3, prev + 1))}
                    className="px-4 py-1.5 rounded-md bg-panel dark:bg-app hover:bg-panel2 dark:hover:bg-panel2 text-ink dark:text-ink/80 text-xs font-semibold flex items-center gap-1.5 border border-line2 transition-colors cursor-pointer"
                  >
                    <span>{currentStep === 1 ? 'Next: Evidence Sources' : 'Next: Processing Options'}</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                )}

                {currentStep !== 4 && (
                  <button
                    type="button"
                    id="wft-auto-start-process-btn"
                    onClick={handleStartProcessing}
                    disabled={isSubmitting}
                    className="px-5 py-2 rounded-md bg-btn hover:bg-btnh disabled:opacity-50 disabled:cursor-not-allowed text-white text-xs font-bold flex items-center gap-2 shadow-sm transition-colors cursor-pointer"
                  >
                    <Play className="w-4 h-4 fill-current" />
                    <span>
                      {isSubmitting
                        ? 'Starting...'
                        : isProcessingRunning
                        ? 'View Execution Monitor'
                        : 'Process Evidence'}
                    </span>
                  </button>
                )}

                {currentStep === 4 && onNavigateToExamine && (
                  <button
                    type="button"
                    data-testid="examine-artifacts-btn"
                    disabled={!canExamineArtifacts}
                    onClick={() => {
                      if (canExamineArtifacts && onNavigateToExamine) {
                        onNavigateToExamine();
                      }
                    }}
                    title="Open Examine Artifacts view for this case"
                    className="px-5 py-1.5 rounded-md bg-btn hover:bg-btnh disabled:bg-line2 dark:disabled:bg-panel2 disabled:text-dim dark:disabled:text-dim disabled:border-line2 dark:disabled:border-line2 disabled:cursor-not-allowed text-white text-xs font-semibold flex items-center gap-1.5 shadow-sm transition-colors cursor-pointer"
                  >
                    <Eye className="w-3.5 h-3.5" />
                    <span>Examine Artifacts</span>
                  </button>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>

      <FileBrowserModal
        isOpen={fileBrowserOpen}
        onClose={() => setFileBrowserOpen(false)}
        onSelect={handleInAppSelect}
        mode={fileBrowserMode}
        title={
          fileBrowserTarget === 'evidence'
            ? fileBrowserMode === 'file'
              ? 'Select Forensic Disk Image (.E01, .VHDX, .RAW, .ISO)'
              : 'Select Evidence Folder or Mounted Drive'
            : 'Select Target Case Storage Directory'
        }
        initialPath={fileBrowserTarget === 'evidence' ? sourcePath : targetStorageDir}
      />
    </>
  );
};
