import React, { useMemo, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  ChevronDown,
  ChevronRight,
  Database,
  Filter,
  Link2,
  Search,
} from 'lucide-react';
import type {
  AnalyzeResponse,
  Evidence,
  Finding,
  FindingCategory,
  Severity,
} from '../types/forensics';
import {
  formatEvidenceValue,
  formatModuleName,
  getCategoryLabel,
} from '../utils/forensics';
import {
  EASE_PREMIUM,
  SECTION_VARIANTS,
  STAGGER_CONTAINER,
  STAGGER_ITEM,
} from '../utils/motion';
import { CategoryPill, SeverityBadge } from './StatusBadges';

interface EvidenceExplorerViewProps {
  data: AnalyzeResponse;
}

interface FindingEntry {
  finding: Finding;
  module: string;
  linkedEvidence: Evidence[];
}

export const EvidenceExplorerView: React.FC<EvidenceExplorerViewProps> = ({
  data,
}) => {
  const [viewMode, setViewMode] = useState<'findings' | 'raw'>('findings');
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [moduleFilter, setModuleFilter] = useState<string>('all');
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  const modules = useMemo(
    () => Array.from(new Set(data.results.map((r) => r.module))),
    [data.results]
  );

  const findingEntries: FindingEntry[] = useMemo(() => {
    const entries: FindingEntry[] = [];
    for (const res of data.results) {
      for (const f of res.findings) {
        const linked = res.evidence.filter((ev) =>
          f.evidence_ids.includes(ev.id)
        );
        entries.push({ finding: f, module: res.module, linkedEvidence: linked });
      }
    }
    return entries;
  }, [data.results]);

  const rawEvidenceEntries = useMemo(
    () =>
      data.results.flatMap((res) =>
        res.evidence.map((ev) => ({ evidence: ev, parentModule: res.module }))
      ),
    [data.results]
  );

  const availableCategories = useMemo(() => {
    const cats = new Set<FindingCategory | string>();
    for (const e of findingEntries) cats.add(e.finding.category);
    return Array.from(cats);
  }, [findingEntries]);

  const filteredFindings = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findingEntries.filter(({ finding, module, linkedEvidence }) => {
      if (categoryFilter !== 'all' && finding.category !== categoryFilter) {
        return false;
      }
      if (severityFilter !== 'all' && finding.severity !== severityFilter) {
        return false;
      }
      if (moduleFilter !== 'all' && module !== moduleFilter) {
        return false;
      }
      if (!q) return true;
      const haystack = [
        finding.id,
        finding.title,
        finding.detail,
        finding.limitations,
        module,
        ...linkedEvidence.map((e) => `${e.id} ${e.label} ${formatEvidenceValue(e.value)}`),
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [findingEntries, categoryFilter, severityFilter, moduleFilter, search]);

  const filteredRawEvidence = useMemo(() => {
    const q = search.trim().toLowerCase();
    return rawEvidenceEntries.filter(({ evidence, parentModule }) => {
      if (moduleFilter !== 'all' && parentModule !== moduleFilter) return false;
      if (!q) return true;
      const haystack = [
        evidence.id,
        evidence.label,
        evidence.source,
        formatEvidenceValue(evidence.value),
        parentModule,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [rawEvidenceEntries, moduleFilter, search]);

  const toggleExpand = (key: string) => {
    setExpandedIds((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <div className="space-y-5">
      {/* Header & Controls */}
      <motion.div
        variants={SECTION_VARIANTS}
        initial="hidden"
        animate="visible"
        className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md"
      >
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-[#171717]">
              Evidence Explorer
            </h2>
            <p className="text-xs text-[#303030]/80">
              Inspect findings, linked evidence records, verification states, and explicit proof limitations.
            </p>
          </div>

          <div className="inline-flex rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-1">
            <button
              type="button"
              onClick={() => setViewMode('findings')}
              className={`dt-btn-interactive rounded-md px-3 py-1.5 text-xs font-semibold ${
                viewMode === 'findings'
                  ? 'bg-[#171717] text-[#F0EFEA]'
                  : 'text-[#303030] hover:text-[#171717]'
              }`}
            >
              Findings ({findingEntries.length})
            </button>
            <button
              type="button"
              onClick={() => setViewMode('raw')}
              className={`dt-btn-interactive rounded-md px-3 py-1.5 text-xs font-semibold ${
                viewMode === 'raw'
                  ? 'bg-[#171717] text-[#F0EFEA]'
                  : 'text-[#303030] hover:text-[#171717]'
              }`}
            >
              All Evidence ({rawEvidenceEntries.length})
            </button>
          </div>
        </div>

        {/* Search & Filter Row */}
        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[#303030]/70" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search ID, title, detail, value…"
              className="w-full rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] py-2 pl-9 pr-3 text-xs text-[#303030] placeholder-[#303030]/55 focus:border-[#171717] focus:outline-none"
            />
          </div>

          {viewMode === 'findings' && (
            <>
              <div className="relative">
                <Filter className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-[#303030]/70" />
                <select
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value)}
                  className="w-full rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] py-2 pl-8 pr-3 text-xs text-[#303030] focus:border-[#171717] focus:outline-none"
                >
                  <option value="all">All Categories</option>
                  {availableCategories.map((cat) => (
                    <option key={cat} value={cat}>
                      {getCategoryLabel(cat)}
                    </option>
                  ))}
                </select>
              </div>

              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="w-full rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] px-3 py-2 text-xs text-[#303030] focus:border-[#171717] focus:outline-none"
              >
                <option value="all">All Severities</option>
                {(['high', 'medium', 'low', 'info'] as Severity[]).map((sev) => (
                  <option key={sev} value={sev}>
                    {sev.toUpperCase()}
                  </option>
                ))}
              </select>
            </>
          )}

          <select
            value={moduleFilter}
            onChange={(e) => setModuleFilter(e.target.value)}
            className="w-full rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] px-3 py-2 text-xs text-[#303030] focus:border-[#171717] focus:outline-none"
          >
            <option value="all">All Modules</option>
            {modules.map((m) => (
              <option key={m} value={m}>
                {formatModuleName(m)} ({m})
              </option>
            ))}
          </select>
        </div>
      </motion.div>

      {/* Findings List */}
      {viewMode === 'findings' && (
        <motion.div
          variants={STAGGER_CONTAINER}
          initial="hidden"
          animate="visible"
          className="space-y-3"
        >
          {filteredFindings.length === 0 ? (
            <div className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-8 text-center text-xs text-[#303030]">
              No findings match the current filters.
            </div>
          ) : (
            filteredFindings.map(({ finding, module, linkedEvidence }, index) => {
              const key = `${module}::${finding.id}::${index}`;
              const isExpanded = Boolean(expandedIds[key]);
              const isMalwareAlert =
                finding.category === 'malware' && finding.severity !== 'info';

              return (
                <motion.div
                  key={key}
                  variants={STAGGER_ITEM}
                  className={`dt-card-hover rounded-xl border shadow-sm ${
                    isMalwareAlert
                      ? 'border-[#B9414B] bg-[#B9414B]/10'
                      : 'border-[#D0D0CC] bg-[#E2E1DC]'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => toggleExpand(key)}
                    className="flex w-full items-start justify-between gap-4 p-4 text-left"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge
                          severity={finding.severity}
                          category={finding.category}
                        />
                        <CategoryPill category={finding.category} />
                        <span className="font-mono text-[11px] text-[#303030]/75">
                          {formatModuleName(module)} • {finding.id}
                        </span>
                      </div>
                      <h3 className="mt-2 text-sm font-semibold text-[#171717]">
                        {finding.title}
                      </h3>
                      <p className="mt-1 text-xs leading-relaxed text-[#303030]">
                        {finding.detail}
                      </p>
                    </div>
                    <div className="mt-1 flex shrink-0 items-center gap-2 text-xs text-[#303030]">
                      {linkedEvidence.length > 0 && (
                        <span className="hidden rounded border border-[#D0D0CC] bg-[#F0EFEA] px-2 py-0.5 font-mono text-[11px] sm:inline">
                          {linkedEvidence.length} evidence
                        </span>
                      )}
                      {isExpanded ? (
                        <ChevronDown className="h-4 w-4 transition-transform duration-150" />
                      ) : (
                        <ChevronRight className="h-4 w-4 transition-transform duration-150" />
                      )}
                    </div>
                  </button>

                  <AnimatePresence initial={false}>
                    {isExpanded && (
                      <motion.div
                        initial={{ opacity: 0, height: 0 }}
                        animate={{ opacity: 1, height: 'auto' }}
                        exit={{ opacity: 0, height: 0 }}
                        transition={{ duration: 0.2, ease: EASE_PREMIUM }}
                        className="overflow-hidden border-t border-[#D0D0CC] bg-[#F0EFEA] px-4 py-4"
                      >
                        <div className="grid gap-3 text-xs sm:grid-cols-2">
                          <div>
                            <span className="font-semibold text-[#171717]">
                              Finding ID:
                            </span>{' '}
                            <code className="font-mono text-[#303030]">
                              {finding.id}
                            </code>
                          </div>
                          <div>
                            <span className="font-semibold text-[#171717]">
                              Producer Module:
                            </span>{' '}
                            <span className="text-[#303030]">
                              {module} (sub-module: {finding.module})
                            </span>
                          </div>
                        </div>

                        {finding.limitations && (
                          <div className="mt-3 rounded-lg border border-[#D0D0CC] bg-[#E2E1DC] p-3 text-xs text-[#303030]">
                            <strong className="text-[#171717]">Limitations:</strong>{' '}
                            {finding.limitations}
                          </div>
                        )}

                        <div className="mt-4">
                          <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-[#171717]">
                            <Link2 className="h-3.5 w-3.5" />
                            Linked Evidence ({linkedEvidence.length})
                          </div>

                          {linkedEvidence.length === 0 ? (
                            <p className="text-xs italic text-[#303030]/75">
                              No evidence IDs linked to this finding.
                            </p>
                          ) : (
                            <div className="space-y-2.5">
                              {linkedEvidence.map((ev) => (
                                <div
                                  key={ev.id}
                                  className="rounded-lg border border-[#D0D0CC] bg-[#E2E1DC] p-3 text-xs"
                                >
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <span className="font-semibold text-[#171717]">
                                      {ev.label}
                                    </span>
                                    <span className="font-mono text-[11px] text-[#303030]/80">
                                      {ev.id} • {ev.verification} •{' '}
                                      {ev.editable ? 'Editable' : 'Non-editable'}
                                    </span>
                                  </div>
                                  <div className="mt-1.5 text-[#303030]">
                                    <strong>Source:</strong> {ev.source}
                                  </div>
                                  <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded bg-[#171717] p-2 font-mono text-[11px] text-[#F0EFEA]">
                                    {formatEvidenceValue(ev.value)}
                                  </pre>
                                  <div className="mt-2 grid gap-2 sm:grid-cols-2">
                                    {ev.can_prove && (
                                      <div className="rounded border border-[#D0D0CC] bg-[#F0EFEA] p-2 text-[11px] text-[#303030]">
                                        <strong className="text-[#171717]">
                                          Can prove:
                                        </strong>{' '}
                                        {ev.can_prove}
                                      </div>
                                    )}
                                    {ev.cannot_prove && (
                                      <div className="rounded border border-[#D0D0CC] bg-[#F0EFEA] p-2 text-[11px] text-[#303030]">
                                        <strong className="text-[#171717]">
                                          Cannot prove:
                                        </strong>{' '}
                                        {ev.cannot_prove}
                                      </div>
                                    )}
                                  </div>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      </motion.div>
                    )}
                  </AnimatePresence>
                </motion.div>
              );
            })
          )}
        </motion.div>
      )}

      {/* Raw Evidence List */}
      {viewMode === 'raw' && (
        <motion.div
          variants={STAGGER_CONTAINER}
          initial="hidden"
          animate="visible"
          className="space-y-3"
        >
          {filteredRawEvidence.length === 0 ? (
            <div className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-8 text-center text-xs text-[#303030]">
              No evidence records match the current filters.
            </div>
          ) : (
            filteredRawEvidence.map(({ evidence, parentModule }, idx) => (
              <motion.div
                key={`${parentModule}-${evidence.id}-${idx}`}
                variants={STAGGER_ITEM}
                className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-4 shadow-sm"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Database className="h-4 w-4 text-[#171717]" />
                    <span className="text-sm font-semibold text-[#171717]">
                      {evidence.label}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                    <span className="rounded border border-[#D0D0CC] bg-[#F0EFEA] px-2 py-0.5 text-[#303030]">
                      {evidence.id}
                    </span>
                    <span className="rounded bg-[#303030] px-2 py-0.5 text-[#F0EFEA]">
                      {evidence.verification}
                    </span>
                    <span className="rounded border border-[#D0D0CC] bg-[#F0EFEA] px-2 py-0.5 text-[#303030]">
                      {evidence.editable ? 'Editable' : 'Non-editable'}
                    </span>
                  </div>
                </div>
                <div className="mt-1.5 text-xs text-[#303030]">
                  <strong>Module:</strong> {formatModuleName(parentModule)} •{' '}
                  <strong>Source:</strong> {evidence.source}
                </div>
                <pre className="mt-2.5 overflow-x-auto whitespace-pre-wrap break-all rounded-lg bg-[#171717] p-3 font-mono text-xs text-[#F0EFEA]">
                  {formatEvidenceValue(evidence.value)}
                </pre>
                {(evidence.can_prove || evidence.cannot_prove) && (
                  <div className="mt-2.5 grid gap-2 text-xs sm:grid-cols-2">
                    {evidence.can_prove && (
                      <div className="rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-2.5 text-[#303030]">
                        <strong className="text-[#171717]">Can prove:</strong>{' '}
                        {evidence.can_prove}
                      </div>
                    )}
                    {evidence.cannot_prove && (
                      <div className="rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-2.5 text-[#303030]">
                        <strong className="text-[#171717]">Cannot prove:</strong>{' '}
                        {evidence.cannot_prove}
                      </div>
                    )}
                  </div>
                )}
              </motion.div>
            ))
          )}
        </motion.div>
      )}
    </div>
  );
};
