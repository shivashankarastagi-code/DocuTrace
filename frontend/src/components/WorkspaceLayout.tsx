import React, { useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  Activity,
  Clock,
  Download,
  FileKey2,
  FileSearch,
  History,
  Home,
  LayoutDashboard,
  Menu,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Tags,
  UploadCloud,
  X,
} from 'lucide-react';
import type {
  AnalyzeResponse,
  HealthResponse,
  SessionHistoryItem,
  WorkspaceTab,
} from '../types/forensics';
import { formatBytes, isAssessmentMalwareDetected } from '../utils/forensics';
import { EASE_PREMIUM } from '../utils/motion';

interface WorkspaceLayoutProps {
  activeTab: WorkspaceTab;
  onSelectTab: (tab: WorkspaceTab) => void;
  onBackToLanding: () => void;
  health: HealthResponse | null;
  onRefreshHealth: () => void;
  currentResult: AnalyzeResponse | null;
  sessionHistory: SessionHistoryItem[];
  onSelectHistoryItem: (item: SessionHistoryItem) => void;
  children: React.ReactNode;
}

const NAV_ITEMS: {
  id: WorkspaceTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  requiresResult?: boolean;
}[] = [
  { id: 'upload', label: 'Upload & Analyze', icon: UploadCloud },
  { id: 'overview', label: 'Results Overview', icon: LayoutDashboard, requiresResult: true },
  { id: 'evidence', label: 'Evidence Explorer', icon: FileSearch, requiresResult: true },
  { id: 'metadata', label: 'Metadata Analysis', icon: Tags, requiresResult: true },
  { id: 'timestamps', label: 'Timestamps', icon: Clock, requiresResult: true },
  { id: 'signatures', label: 'Digital Signatures', icon: FileKey2, requiresResult: true },
  { id: 'malware', label: 'Malware Scan', icon: ShieldAlert, requiresResult: true },
  { id: 'reports', label: 'Reports & Export', icon: Download, requiresResult: true },
];

export const WorkspaceLayout: React.FC<WorkspaceLayoutProps> = ({
  activeTab,
  onSelectTab,
  onBackToLanding,
  health,
  onRefreshHealth,
  currentResult,
  sessionHistory,
  onSelectHistoryItem,
  children,
}) => {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between bg-[#171717] text-[#F0EFEA]">
      <div className="space-y-6 p-4">
        {/* Brand */}
        <div className="flex items-center justify-between border-b border-[#303030] pb-4">
          <button
            type="button"
            onClick={onBackToLanding}
            className="flex items-center gap-2.5 text-left transition-opacity hover:opacity-85"
          >
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-[#D0D0CC]/25 bg-[#303030] text-[#F0EFEA]">
              <FileSearch className="h-5 w-5" />
            </div>
            <div>
              <div className="text-base font-bold leading-none text-[#F0EFEA]">
                DocuTrace
              </div>
              <div className="mt-1 text-[11px] text-[#D0D0CC]">
                Forensic Workspace
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={onBackToLanding}
            title="Return to Landing Page"
            className="rounded-lg p-1.5 text-[#D0D0CC] hover:bg-[#303030] hover:text-[#F0EFEA]"
          >
            <Home className="h-4 w-4" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const disabled = Boolean(item.requiresResult && !currentResult);
            const active = activeTab === item.id;
            const isMalwareItem =
              item.id === 'malware' &&
              currentResult &&
              isAssessmentMalwareDetected(currentResult.assessment);

            return (
              <button
                key={item.id}
                type="button"
                disabled={disabled}
                onClick={() => {
                  onSelectTab(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`dt-btn-interactive flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-left text-xs font-medium ${
                  active
                    ? 'bg-[#F0EFEA] text-[#171717] shadow-sm'
                    : disabled
                    ? 'cursor-not-allowed text-[#D0D0CC]/35'
                    : 'text-[#E2E1DC] hover:bg-[#303030] hover:text-[#F0EFEA]'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon
                    className={`h-4 w-4 ${
                      isMalwareItem && !active ? 'text-[#B9414B]' : ''
                    }`}
                  />
                  <span>{item.label}</span>
                </span>
                {isMalwareItem && (
                  <span className="h-2 w-2 rounded-full bg-[#B9414B]" />
                )}
              </button>
            );
          })}
        </nav>

        {/* Session Analysis History (honest: in-memory browser session only) */}
        <div className="border-t border-[#303030] pt-4">
          <div className="mb-2 flex items-center justify-between">
            <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#D0D0CC]">
              <History className="h-3.5 w-3.5" />
              Session History
            </div>
            <span className="font-mono text-[10px] text-[#D0D0CC]/75">
              In-memory
            </span>
          </div>

          {sessionHistory.length === 0 ? (
            <p className="rounded-lg bg-[#303030]/60 p-2.5 text-[11px] leading-relaxed text-[#D0D0CC]">
              No scans in this session yet. Backend does not persist history across restarts.
            </p>
          ) : (
            <div className="max-h-48 space-y-1.5 overflow-y-auto pr-1">
              {sessionHistory.map((item) => {
                const selected = currentResult?.report_id === item.report_id;
                const malwareHit = isAssessmentMalwareDetected(
                  item.data.assessment
                );
                return (
                  <button
                    key={item.report_id}
                    type="button"
                    onClick={() => {
                      onSelectHistoryItem(item);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full rounded-lg border p-2 text-left text-[11px] transition-colors ${
                      selected
                        ? 'border-[#F0EFEA] bg-[#303030]'
                        : 'border-[#303030] bg-[#171717] hover:border-[#D0D0CC]/50'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1.5">
                      <span className="truncate font-semibold text-[#F0EFEA]">
                        {item.data.context.original_name}
                      </span>
                      {malwareHit && (
                        <span className="h-2 w-2 shrink-0 rounded-full bg-[#B9414B]" />
                      )}
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[10px] text-[#D0D0CC]">
                      {item.data.context.detected_format.toUpperCase()} •{' '}
                      {item.data.assessment.overall_status}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Bottom Engine Status */}
      <div className="border-t border-[#303030] bg-[#303030]/50 p-4 text-xs">
        <div className="mb-2 flex items-center justify-between">
          <span className="flex items-center gap-1.5 font-semibold text-[#F0EFEA]">
            <Activity className="h-3.5 w-3.5 text-[#D0D0CC]" />
            Backend Status
          </span>
          <button
            type="button"
            onClick={onRefreshHealth}
            title="Refresh backend & ClamAV status"
            className="rounded p-1 text-[#D0D0CC] hover:bg-[#303030] hover:text-[#F0EFEA]"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
        </div>
        {health ? (
          <div className="space-y-1 text-[11px] text-[#D0D0CC]">
            <div className="flex items-center justify-between">
              <span>Python API:</span>
              <span className="font-semibold text-[#F0EFEA]">Connected</span>
            </div>
            <div className="flex items-center justify-between">
              <span>ClamAV daemon:</span>
              <span
                className={`font-semibold ${
                  health.clamav.reachable ? 'text-[#F0EFEA]' : 'text-[#D0D0CC]'
                }`}
              >
                {health.clamav.reachable ? 'Reachable' : 'Unavailable'}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span>VirusTotal:</span>
              <span className="text-[#E2E1DC]">
                {health.virustotal_configured ? 'Enabled' : 'Disabled'}
              </span>
            </div>
          </div>
        ) : (
          <div className="text-[11px] text-[#D0D0CC]">
            Connecting to API…
          </div>
        )}
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-transparent text-[#303030]">
      {/* Desktop Sidebar */}
      <aside className="hidden w-72 shrink-0 border-r border-[#D0D0CC] lg:block">
        <div className="sticky top-0 h-screen overflow-y-auto">
          {sidebarContent}
        </div>
      </aside>

      {/* Mobile Drawer */}
      <AnimatePresence>
        {mobileMenuOpen && (
          <div className="fixed inset-0 z-50 flex lg:hidden">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.18 }}
              className="fixed inset-0 bg-[#171717]/60"
              onClick={() => setMobileMenuOpen(false)}
            />
            <motion.div
              initial={{ x: '-100%' }}
              animate={{ x: 0 }}
              exit={{ x: '-100%' }}
              transition={{ duration: 0.24, ease: EASE_PREMIUM }}
              className="relative z-10 h-full w-72 max-w-[85vw] overflow-y-auto border-r border-[#303030]"
            >
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="dt-btn-interactive absolute right-3 top-3 rounded-lg bg-[#303030] p-1.5 text-[#F0EFEA]"
              >
                <X className="h-4 w-4" />
              </button>
              {sidebarContent}
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Context Header */}
        <header className="sticky top-0 z-30 border-b border-[#D0D0CC] bg-[#303030]/95 px-4 py-3 text-[#F0EFEA] backdrop-blur-sm sm:px-6">
          <div className="mx-auto flex max-w-6xl items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                className="rounded-lg border border-[#D0D0CC]/25 bg-[#171717] p-2 text-[#F0EFEA] lg:hidden"
                aria-label="Open navigation menu"
              >
                <Menu className="h-4 w-4" />
              </button>

              <div className="min-w-0">
                <h1 className="truncate text-sm font-semibold text-[#F0EFEA] sm:text-base">
                  {NAV_ITEMS.find((n) => n.id === activeTab)?.label}
                </h1>
                {currentResult ? (
                  <div className="truncate font-mono text-[11px] text-[#D0D0CC]">
                    {currentResult.context.original_name} (
                    {currentResult.context.detected_format.toUpperCase()},{' '}
                    {formatBytes(currentResult.context.size)})
                  </div>
                ) : (
                  <div className="text-[11px] text-[#D0D0CC]">
                    No document analyzed yet
                  </div>
                )}
              </div>
            </div>

            <div className="flex items-center gap-2.5">
              {currentResult && (
                <button
                  type="button"
                  onClick={() => onSelectTab('upload')}
                  className="dt-btn-interactive inline-flex items-center gap-1.5 rounded-lg border border-[#D0D0CC]/30 bg-[#171717] px-3 py-1.5 text-xs font-medium text-[#F0EFEA] hover:bg-[#F0EFEA] hover:text-[#171717]"
                >
                  <UploadCloud className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">New Scan</span>
                </button>
              )}

              <div className="hidden items-center gap-1.5 rounded-full border border-[#D0D0CC]/25 bg-[#171717] px-3 py-1 text-[11px] sm:flex">
                <ShieldCheck
                  className={`h-3.5 w-3.5 ${
                    health?.clamav.reachable
                      ? 'text-[#F0EFEA]'
                      : 'text-[#D0D0CC]/60'
                  }`}
                />
                <span className="text-[#E2E1DC]">
                  {health?.clamav.reachable ? 'ClamAV Online' : 'ClamAV Offline'}
                </span>
              </div>
            </div>
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6">
          {children}
        </main>
      </div>
    </div>
  );
};
