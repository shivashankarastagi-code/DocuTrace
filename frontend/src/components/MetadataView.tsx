import React from 'react';
import { motion } from 'framer-motion';
import {
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  Info,
  Tags,
} from 'lucide-react';
import type { AnalyzeResponse } from '../types/forensics';
import {
  extractMetadataSections,
  formatEvidenceValue,
  formatModuleName,
} from '../utils/forensics';
import { STAGGER_CONTAINER, STAGGER_ITEM } from '../utils/motion';
import { SeverityBadge } from './StatusBadges';

interface MetadataViewProps {
  data: AnalyzeResponse;
}

export const MetadataView: React.FC<MetadataViewProps> = ({ data }) => {
  const sections = extractMetadataSections(
    data.results,
    data.context.detected_format
  );

  return (
    <motion.div
      variants={STAGGER_CONTAINER}
      initial="hidden"
      animate="visible"
      className="space-y-6"
    >
      {/* Header Disclaimer */}
      <motion.div
        variants={STAGGER_ITEM}
        className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-4"
      >
        <div className="flex items-start gap-3">
          <Info className="mt-0.5 h-5 w-5 shrink-0 text-[#171717]" />
          <div className="text-xs leading-relaxed text-[#303030]">
            <strong className="text-[#171717]">Forensic Interpretation Note:</strong>{' '}
            Document metadata (PDF Info/XMP, DOCX core/app XML, JPEG EXIF, PNG text chunks) is
            self-reported and user-editable. Missing metadata is normal for screenshots, privacy-stripped
            files, and minimal writers—it is <strong>never</strong> classified as proof of tampering.
          </div>
        </div>
      </motion.div>

      {/* 1. Available Metadata */}
      <motion.section
        variants={STAGGER_ITEM}
        className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md"
      >
        <div className="mb-4 flex items-center justify-between border-b border-[#D0D0CC] pb-3">
          <div className="flex items-center gap-2">
            <Tags className="h-4 w-4 text-[#171717]" />
            <h2 className="text-base font-semibold text-[#171717]">
              Available Metadata ({sections.available.length})
            </h2>
          </div>
          <span className="font-mono text-xs uppercase text-[#303030]">
            Format: {data.context.detected_format}
          </span>
        </div>

        {sections.available.length === 0 ? (
          <p className="text-xs italic text-[#303030]/75">
            No embedded metadata fields were extracted from this document.
          </p>
        ) : (
          <div className="grid gap-3 md:grid-cols-2">
            {sections.available.map((ev) => (
              <div
                key={ev.id}
                className="rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-3.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-[#171717]">
                    {ev.label}
                  </span>
                  <span className="rounded border border-[#D0D0CC] bg-[#E2E1DC] px-2 py-0.5 font-mono text-[10px] text-[#303030]">
                    {ev.editable ? 'Editable' : 'Read-only'} • {ev.verification}
                  </span>
                </div>
                <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded bg-[#171717] p-2 font-mono text-xs text-[#F0EFEA]">
                  {formatEvidenceValue(ev.value)}
                </pre>
                <div className="mt-1.5 text-[11px] text-[#303030]/80">
                  Source: {ev.source}
                </div>
              </div>
            ))}
          </div>
        )}
      </motion.section>

      {/* 2. Suspicious / Discrepant Metadata */}
      <motion.section
        variants={STAGGER_ITEM}
        className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md"
      >
        <div className="mb-4 flex items-center gap-2 border-b border-[#D0D0CC] pb-3">
          <AlertTriangle className="h-4 w-4 text-[#171717]" />
          <h2 className="text-base font-semibold text-[#171717]">
            Suspicious or Discrepant Metadata ({sections.suspicious.length})
          </h2>
        </div>

        {sections.suspicious.length === 0 ? (
          <div className="flex items-center gap-2 rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-3.5 text-xs text-[#303030]">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-[#171717]" />
            <span>
              No metadata inconsistencies, backwards dates, or editor-tool indicators were reported.
            </span>
          </div>
        ) : (
          <div className="space-y-3">
            {sections.suspicious.map((f) => (
              <div
                key={f.id}
                className="rounded-lg border border-[#303030] bg-[#F0EFEA] p-4"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={f.severity} category={f.category} />
                  <span className="font-mono text-[11px] text-[#303030]/80">
                    {f.id}
                  </span>
                </div>
                <h3 className="mt-2 text-sm font-semibold text-[#171717]">
                  {f.title}
                </h3>
                <p className="mt-1 text-xs leading-relaxed text-[#303030]">
                  {f.detail}
                </p>
                {f.limitations && (
                  <p className="mt-2 text-[11px] text-[#303030]/85">
                    <strong className="text-[#171717]">Limitation:</strong> {f.limitations}
                  </p>
                )}
              </div>
            ))}
          </div>
        )}
      </motion.section>

      {/* 3. Missing Metadata */}
      <motion.section
        variants={STAGGER_ITEM}
        className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md"
      >
        <div className="mb-4 flex items-center gap-2 border-b border-[#D0D0CC] pb-3">
          <Info className="h-4 w-4 text-[#171717]" />
          <h2 className="text-base font-semibold text-[#171717]">
            Missing Metadata (Informational — Not Proof of Tampering)
          </h2>
        </div>

        {sections.missingFindings.length === 0 &&
        sections.missingFieldsNote.length === 0 ? (
          <p className="text-xs text-[#303030]/80">
            No missing-metadata notices were emitted by the backend analyzers.
          </p>
        ) : (
          <div className="space-y-3">
            {sections.missingFindings.map((f) => (
              <div
                key={f.id}
                className="rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-4"
              >
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={f.severity} category={f.category} />
                  <span className="text-sm font-semibold text-[#171717]">
                    {f.title}
                  </span>
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-[#303030]">
                  {f.detail}
                </p>
                {f.limitations && (
                  <p className="mt-1.5 text-[11px] text-[#303030]/80">
                    {f.limitations}
                  </p>
                )}
              </div>
            ))}

            {sections.missingFieldsNote.length > 0 && (
              <div className="rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-4 text-xs text-[#303030]">
                <div className="font-semibold text-[#171717]">
                  DOCX Properties Absent in Extracted XML:
                </div>
                <p className="mt-1">
                  {sections.missingFieldsNote.join(', ')}. Leaving Office properties
                  empty is normal and is not evidence of tampering.
                </p>
              </div>
            )}
          </div>
        )}
      </motion.section>

      {/* 4. Unsupported / Unreadable Metadata */}
      <motion.section
        variants={STAGGER_ITEM}
        className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md"
      >
        <div className="mb-4 flex items-center gap-2 border-b border-[#D0D0CC] pb-3">
          <HelpCircle className="h-4 w-4 text-[#171717]" />
          <h2 className="text-base font-semibold text-[#171717]">
            Unsupported or Unreadable Metadata ({sections.unsupportedWarnings.length})
          </h2>
        </div>

        {sections.unsupportedWarnings.length === 0 ? (
          <p className="text-xs text-[#303030]/80">
            No unreadable, encrypted, or unsupported metadata blocks were flagged during analysis.
          </p>
        ) : (
          <div className="space-y-2.5">
            {sections.unsupportedWarnings.map((item, idx) => (
              <div
                key={idx}
                className="rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-3.5 text-xs text-[#303030]"
              >
                <span className="font-semibold text-[#171717]">
                  {formatModuleName(item.module)}:
                </span>{' '}
                {item.message}
              </div>
            ))}
          </div>
        )}
      </motion.section>
    </motion.div>
  );
};
