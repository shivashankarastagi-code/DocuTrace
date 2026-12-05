import React from 'react';
import { motion } from 'framer-motion';
import { AlertTriangle, Clock, Info } from 'lucide-react';
import type { AnalyzeResponse } from '../types/forensics';
import { extractTimestampRows, formatModuleName } from '../utils/forensics';
import { STAGGER_CONTAINER, STAGGER_ITEM } from '../utils/motion';

interface TimestampsViewProps {
  data: AnalyzeResponse;
}

export const TimestampsView: React.FC<TimestampsViewProps> = ({ data }) => {
  const rows = extractTimestampRows(data.results);

  return (
    <motion.div
      variants={STAGGER_CONTAINER}
      initial="hidden"
      animate="visible"
      className="space-y-6"
    >
      {/* Caution Notice */}
      <motion.div
        variants={STAGGER_ITEM}
        className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-4"
      >
        <div className="flex items-start gap-3">
          <Info className="mt-0.5 h-5 w-5 shrink-0 text-[#171717]" />
          <div className="text-xs leading-relaxed text-[#303030]">
            <strong className="text-[#171717]">Recorded Values, Not Verified Events:</strong>{' '}
            All timestamps below come directly from embedded document metadata. Software clocks,
            timezone settings, file copies, or free metadata editors can alter them. DocuTrace
            preserves the exact raw string alongside any ISO-normalized representation.
          </div>
        </div>
      </motion.div>

      {/* Timestamp Table / Cards */}
      <motion.div
        variants={STAGGER_ITEM}
        className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md"
      >
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-[#D0D0CC] pb-3">
          <div className="flex items-center gap-2">
            <Clock className="h-4 w-4 text-[#171717]" />
            <h2 className="text-base font-semibold text-[#171717]">
              Timestamp Evidence ({rows.length})
            </h2>
          </div>
        </div>

        {rows.length === 0 ? (
          <div className="rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-6 text-center text-xs text-[#303030]">
            No timestamp evidence was found in this document’s metadata.
          </div>
        ) : (
          <div className="space-y-3">
            {rows.map((row) => (
              <div
                key={row.id}
                className="rounded-xl border border-[#D0D0CC] bg-[#F0EFEA] p-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="text-sm font-semibold text-[#171717]">
                      {row.timestampType}
                    </div>
                    <div className="mt-0.5 text-xs text-[#303030]/80">
                      Source: {row.source} • Module: {formatModuleName(row.module)}
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2 text-[11px] font-mono">
                    <span className="rounded border border-[#D0D0CC] bg-[#E2E1DC] px-2.5 py-0.5 text-[#303030]">
                      Verification: {row.verification}
                    </span>
                    <span className="rounded bg-[#303030] px-2.5 py-0.5 text-[#F0EFEA]">
                      {row.editable ? 'User-editable' : 'Non-editable'}
                    </span>
                  </div>
                </div>

                <div className="mt-3 grid gap-3 sm:grid-cols-2">
                  <div className="rounded-lg bg-[#171717] p-3">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-[#D0D0CC]">
                      Raw Value
                    </div>
                    <div className="mt-1 break-all font-mono text-xs text-[#F0EFEA]">
                      {row.rawValue}
                    </div>
                  </div>
                  <div className="rounded-lg border border-[#D0D0CC] bg-[#E2E1DC] p-3">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-[#303030]/80">
                      Normalized Value
                    </div>
                    <div className="mt-1 break-all font-mono text-xs text-[#171717]">
                      {row.normalizedValue ?? 'Could not normalize'}
                    </div>
                  </div>
                </div>

                {row.warning && (
                  <div className="mt-3 flex items-center gap-2 rounded-lg border border-[#303030] bg-[#E2E1DC] px-3 py-2 text-xs text-[#171717]">
                    <AlertTriangle className="h-4 w-4 shrink-0" />
                    <span>Parse warning: {row.warning}</span>
                  </div>
                )}

                {(row.canProve || row.cannotProve) && (
                  <div className="mt-3 grid gap-2 text-[11px] sm:grid-cols-2">
                    {row.canProve && (
                      <div className="rounded border border-[#D0D0CC] bg-[#E2E1DC] p-2.5 text-[#303030]">
                        <strong className="text-[#171717]">Can prove:</strong>{' '}
                        {row.canProve}
                      </div>
                    )}
                    {row.cannotProve && (
                      <div className="rounded border border-[#D0D0CC] bg-[#E2E1DC] p-2.5 text-[#303030]">
                        <strong className="text-[#171717]">Cannot prove:</strong>{' '}
                        {row.cannotProve}
                      </div>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </motion.div>
    </motion.div>
  );
};
