import React, { useState } from 'react';
import { motion } from 'framer-motion';
import {
  AlertTriangle,
  ArrowRight,
  Ban,
  Check,
  CheckCircle2,
  Copy,
  FileText,
  Info,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type { AnalyzeResponse, WorkspaceTab } from '../types/forensics';
import {
  collectAllLimitations,
  formatBytes,
  formatModuleName,
  getIntegrityConcernMeta,
  getMalwareRiskMeta,
  getOverallStatusStyle,
} from '../utils/forensics';
import {
  BUTTON_TAP_PROPS,
  SECTION_VARIANTS,
  STAGGER_CONTAINER,
  STAGGER_ITEM,
} from '../utils/motion';
import {
  CategoryPill,
  ModuleStatusBadge,
  SeverityBadge,
} from './StatusBadges';

interface OverviewViewProps {
  data: AnalyzeResponse;
  onNavigateTab: (tab: WorkspaceTab) => void;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  data,
  onNavigateTab,
}) => {
  const { context, results, assessment } = data;
  const [copiedSha, setCopiedSha] = useState(false);

  const statusStyle = getOverallStatusStyle(assessment.overall_status);
  const malwareMeta = getMalwareRiskMeta(assessment.malware_risk);
  const integrityMeta = getIntegrityConcernMeta(assessment.integrity_concern);

  const allFindings = results.flatMap((r) =>
    r.findings.map((f) => ({ finding: f, module: r.module }))
  );
  const totalEvidence = results.reduce((sum, r) => sum + r.evidence.length, 0);
  const totalWarnings = results.reduce((sum, r) => sum + r.warnings.length, 0);
  const totalErrors = results.reduce((sum, r) => sum + r.errors.length, 0);
  const limitations = collectAllLimitations(results);

  const importantFindings = allFindings.filter(
    ({ finding }) => finding.severity === 'high' || finding.severity === 'medium'
  );

  const handleCopySha = async () => {
    try {
      await navigator.clipboard.writeText(context.sha256);
      setCopiedSha(true);
      setTimeout(() => setCopiedSha(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <motion.div
      variants={STAGGER_CONTAINER}
      initial="hidden"
      animate="visible"
      className="space-y-6"
    >
      {/* Overall Status Banner (kept visually stable) */}
      <motion.div
        variants={SECTION_VARIANTS}
        className={`rounded-xl border p-6 shadow-md ${statusStyle.bg} ${statusStyle.border}`}
      >
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3.5">
            {statusStyle.isMalware ? (
              <ShieldAlert className="h-8 w-8 shrink-0 text-[#B9414B]" />
            ) : assessment.overall_status === 'No known threat detected' ? (
              <ShieldCheck className="h-8 w-8 shrink-0 text-[#171717]" />
            ) : (
              <AlertTriangle className="h-8 w-8 shrink-0 text-[#171717]" />
            )}
            <div>
              <div className="text-xs font-semibold uppercase tracking-wider opacity-85">
                Overall Assessment
              </div>
              <h2 className={`text-2xl font-bold ${statusStyle.text}`}>
                {assessment.overall_status}
              </h2>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-full border border-[#D0D0CC] bg-[#F0EFEA] px-3 py-1 text-xs font-semibold uppercase tracking-wider text-[#303030]">
              Confidence: {assessment.confidence}
            </span>
            <motion.button
              type="button"
              {...BUTTON_TAP_PROPS}
              onClick={() => onNavigateTab('reports')}
              className="dt-btn-interactive inline-flex items-center gap-1.5 rounded-lg bg-[#171717] px-3.5 py-1.5 text-xs font-semibold text-[#F0EFEA] hover:bg-[#303030] hover:text-[#F0EFEA]"
            >
              Export Reports
              <ArrowRight className="h-3.5 w-3.5" />
            </motion.button>
          </div>
        </div>
      </motion.div>

      {/* Dual Assessment Badges + Quick Counts */}
      <motion.div
        variants={STAGGER_ITEM}
        className="grid gap-4 md:grid-cols-2 lg:grid-cols-4"
      >
        <div className={`rounded-xl border p-4 shadow-sm ${malwareMeta.classes}`}>
          <div className="text-xs font-medium uppercase tracking-wider opacity-80">
            Malware Risk
          </div>
          <div className="mt-1.5 text-lg font-bold">{malwareMeta.label}</div>
          <button
            type="button"
            onClick={() => onNavigateTab('malware')}
            className="mt-2 inline-flex items-center gap-1 text-xs underline underline-offset-4 opacity-90 hover:opacity-100"
          >
            View ClamAV details <ArrowRight className="h-3 w-3" />
          </button>
        </div>

        <div className={`rounded-xl border p-4 shadow-sm ${integrityMeta.classes}`}>
          <div className="text-xs font-medium uppercase tracking-wider opacity-80">
            Integrity Concern
          </div>
          <div className="mt-1.5 text-lg font-bold">{integrityMeta.label}</div>
          <button
            type="button"
            onClick={() => onNavigateTab('metadata')}
            className="mt-2 inline-flex items-center gap-1 text-xs underline underline-offset-4 opacity-90 hover:opacity-100"
          >
            Inspect metadata &amp; structure <ArrowRight className="h-3 w-3" />
          </button>
        </div>

        <div
          className="dt-ui-breathe dt-shadow-breathe-subtle rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-4 shadow-sm"
          style={{ '--dt-dur': '7.2s', '--dt-delay': '-1.4s' } as React.CSSProperties}
        >
          <div className="text-xs font-medium uppercase tracking-wider text-[#303030]/75">
            Evidence &amp; Findings
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-[#171717]">
              {totalEvidence}
            </span>
            <span className="text-xs text-[#303030]">
              evidence items • {allFindings.length} findings
            </span>
          </div>
          <button
            type="button"
            onClick={() => onNavigateTab('evidence')}
            className="mt-2 inline-flex items-center gap-1 text-xs text-[#171717] underline underline-offset-4 hover:opacity-75"
          >
            Open Evidence Explorer <ArrowRight className="h-3 w-3" />
          </button>
        </div>

        <div
          className="dt-ui-breathe dt-shadow-breathe-subtle rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-4 shadow-sm"
          style={{ '--dt-dur': '8.4s', '--dt-delay': '-3.8s' } as React.CSSProperties}
        >
          <div className="text-xs font-medium uppercase tracking-wider text-[#303030]/75">
            Warnings &amp; Errors
          </div>
          <div className="mt-1.5 flex items-baseline gap-3">
            <span className="text-2xl font-bold text-[#171717]">
              {totalWarnings}
            </span>
            <span className="text-xs text-[#303030]">warnings</span>
            <span className="text-2xl font-bold text-[#171717]">
              {totalErrors}
            </span>
            <span className="text-xs text-[#303030]">errors</span>
          </div>
          <div className="mt-2 text-[11px] text-[#303030]/80">
            {results.filter((r) => r.status === 'completed').length} completed •{' '}
            {results.filter((r) => r.status === 'skipped').length} skipped
          </div>
        </div>
      </motion.div>

      {/* File Information + Module Results */}
      <motion.div
        variants={STAGGER_ITEM}
        className="grid gap-6 lg:grid-cols-12"
      >
        <div className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md lg:col-span-5">
          <div className="mb-3 flex items-center gap-2 border-b border-[#D0D0CC] pb-3">
            <FileText className="h-4 w-4 text-[#171717]" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-[#171717]">
              File Information
            </h3>
          </div>
          <dl className="space-y-3 text-xs">
            <div>
              <dt className="text-[#303030]/75">Original Filename</dt>
              <dd className="mt-0.5 break-all font-medium text-[#171717]">
                {context.original_name}
              </dd>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <dt className="text-[#303030]/75">Detected Format</dt>
                <dd className="mt-0.5 font-mono font-semibold uppercase text-[#171717]">
                  {context.detected_format || 'unknown'}
                </dd>
              </div>
              <div>
                <dt className="text-[#303030]/75">File Size</dt>
                <dd className="mt-0.5 font-mono text-[#171717]">
                  {formatBytes(context.size)}
                </dd>
              </div>
            </div>
            <div>
              <dt className="flex items-center justify-between text-[#303030]/75">
                <span>SHA-256 Digest</span>
                <button
                  type="button"
                  onClick={handleCopySha}
                  className="dt-btn-interactive inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-[#171717] hover:bg-[#D0D0CC]/50"
                >
                  {copiedSha ? (
                    <>
                      <Check className="h-3 w-3" /> Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" /> Copy
                    </>
                  )}
                </button>
              </dt>
              <dd className="mt-1 break-all rounded-lg bg-[#171717] p-2.5 font-mono text-[11px] text-[#F0EFEA]">
                {context.sha256}
              </dd>
            </div>
          </dl>
        </div>

        <div className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md lg:col-span-7">
          <div className="mb-3 flex items-center justify-between border-b border-[#D0D0CC] pb-3">
            <h3 className="text-sm font-semibold uppercase tracking-wider text-[#171717]">
              Analyzer Modules
            </h3>
            <span className="text-xs text-[#303030]/80">
              {results.length} module result(s)
            </span>
          </div>
          <div className="divide-y divide-[#D0D0CC]">
            {results.map((mod) => (
              <div
                key={mod.module}
                className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs"
              >
                <div>
                  <div className="font-semibold text-[#171717]">
                    {formatModuleName(mod.module)}
                  </div>
                  <div className="font-mono text-[11px] text-[#303030]/75">
                    {mod.module} • {mod.evidence.length} evidence •{' '}
                    {mod.findings.length} findings
                  </div>
                </div>
                <ModuleStatusBadge status={mod.status} />
              </div>
            ))}
          </div>
        </div>
      </motion.div>

      {/* Important Findings (Medium / High) */}
      <motion.div
        variants={STAGGER_ITEM}
        className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md"
      >
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-[#D0D0CC] pb-3">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-[#171717]">
            Important Findings (Medium &amp; High Severity)
          </h3>
          <button
            type="button"
            onClick={() => onNavigateTab('evidence')}
            className="text-xs font-medium text-[#171717] underline underline-offset-4 hover:opacity-75"
          >
            Browse all {allFindings.length} finding(s)
          </button>
        </div>

        {importantFindings.length === 0 ? (
          <div className="flex items-center gap-2.5 rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-4 text-xs text-[#303030]">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-[#171717]" />
            <span>
              No medium or high severity findings were reported by the completed analyzers.
              Inspect informational and low-severity findings in the Evidence Explorer.
            </span>
          </div>
        ) : (
          <div className="space-y-3">
            {importantFindings.map(({ finding, module }) => (
              <div
                key={`${module}-${finding.id}`}
                className={`rounded-lg border p-4 ${
                  finding.category === 'malware'
                    ? 'border-[#B9414B] bg-[#B9414B]/12'
                    : 'border-[#D0D0CC] bg-[#F0EFEA]'
                }`}
              >
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge
                    severity={finding.severity}
                    category={finding.category}
                  />
                  <CategoryPill category={finding.category} />
                  <span className="font-mono text-[11px] text-[#303030]/75">
                    {module} • {finding.id}
                  </span>
                </div>
                <h4 className="mt-2 text-sm font-semibold text-[#171717]">
                  {finding.title}
                </h4>
                <p className="mt-1 text-xs leading-relaxed text-[#303030]">
                  {finding.detail}
                </p>
              </div>
            ))}
          </div>
        )}
      </motion.div>

      {/* Warnings & Errors Section */}
      {(totalWarnings > 0 || totalErrors > 0) && (
        <motion.div
          variants={STAGGER_ITEM}
          className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md"
        >
          <h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-[#171717]">
            Module Warnings &amp; Errors
          </h3>
          <div className="space-y-2.5">
            {results.map((mod) => (
              <React.Fragment key={mod.module}>
                {mod.errors.map((err, idx) => (
                  <div
                    key={`${mod.module}-err-${idx}`}
                    className="flex items-start gap-2.5 rounded-lg border border-[#171717] bg-[#303030] p-3 text-xs text-[#F0EFEA]"
                  >
                    <XCircle className="mt-0.5 h-4 w-4 shrink-0" />
                    <div>
                      <span className="font-semibold">
                        Error ({formatModuleName(mod.module)}):
                      </span>{' '}
                      {err}
                    </div>
                  </div>
                ))}
                {mod.warnings.map((warn, idx) => (
                  <div
                    key={`${mod.module}-warn-${idx}`}
                    className="flex items-start gap-2.5 rounded-lg border border-[#303030]/50 bg-[#F0EFEA] p-3 text-xs text-[#303030]"
                  >
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#171717]" />
                    <div>
                      <span className="font-semibold text-[#171717]">
                        Warning ({formatModuleName(mod.module)}):
                      </span>{' '}
                      {warn}
                    </div>
                  </div>
                ))}
              </React.Fragment>
            ))}
          </div>
        </motion.div>
      )}

      {/* Confidence Notes, What Cannot Prove & Recommended Steps */}
      <motion.div
        variants={STAGGER_ITEM}
        className="grid gap-6 lg:grid-cols-2"
      >
        <div className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md">
          <div className="mb-3 flex items-center gap-2 border-b border-[#D0D0CC] pb-3">
            <Info className="h-4 w-4 text-[#171717]" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-[#171717]">
              Confidence Notes &amp; Recommended Steps
            </h3>
          </div>

          {assessment.confidence_notes.length > 0 && (
            <div className="mb-4">
              <div className="mb-2 text-xs font-semibold text-[#171717]">
                Why confidence is {assessment.confidence.toUpperCase()}:
              </div>
              <ul className="space-y-1.5 text-xs text-[#303030]">
                {assessment.confidence_notes.map((note, idx) => (
                  <li key={idx} className="flex gap-2">
                    <span className="text-[#171717]">•</span>
                    <span>{note}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {assessment.recommended_steps.length > 0 && (
            <div className="border-t border-[#D0D0CC] pt-4">
              <div className="mb-2 text-xs font-semibold text-[#171717]">
                Recommended Next Steps:
              </div>
              <ul className="space-y-1.5 text-xs text-[#303030]">
                {assessment.recommended_steps.map((step, idx) => (
                  <li key={idx} className="flex gap-2">
                    <span className="font-mono text-[#171717]">→</span>
                    <span>{step}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md">
          <div className="mb-3 flex items-center gap-2 border-b border-[#D0D0CC] pb-3">
            <Ban className="h-4 w-4 text-[#171717]" />
            <h3 className="text-sm font-semibold uppercase tracking-wider text-[#171717]">
              What This Tool Cannot Prove
            </h3>
          </div>
          {limitations.length === 0 ? (
            <p className="text-xs italic text-[#303030]/75">
              No specific module limitations were recorded for this scan.
            </p>
          ) : (
            <ul className="max-h-72 space-y-2 overflow-y-auto pr-1 text-xs text-[#303030]">
              {limitations.map((item, idx) => (
                <li
                  key={idx}
                  className="rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-2.5 leading-relaxed"
                >
                  <span className="font-semibold text-[#171717]">
                    {item.source}:
                  </span>{' '}
                  {item.text}
                </li>
              ))}
            </ul>
          )}
        </div>
      </motion.div>
    </motion.div>
  );
};
