import React, { useState } from 'react';
import { motion } from 'framer-motion';
import {
  AlertCircle,
  Download,
  FileCode2,
  FileJson,
  FileText,
  Loader2,
} from 'lucide-react';
import { downloadReport } from '../api/client';
import type { AnalyzeResponse } from '../types/forensics';
import { formatBytes } from '../utils/forensics';
import {
  BUTTON_TAP_PROPS,
  SECTION_VARIANTS,
  STAGGER_CONTAINER,
  STAGGER_ITEM,
} from '../utils/motion';

interface ReportsViewProps {
  data: AnalyzeResponse;
}

export const ReportsView: React.FC<ReportsViewProps> = ({ data }) => {
  const [downloading, setDownloading] = useState<'json' | 'html' | 'pdf' | null>(
    null
  );
  const [error, setError] = useState<string | null>(null);

  const handleDownload = async (format: 'json' | 'html' | 'pdf') => {
    setError(null);
    setDownloading(format);
    try {
      await downloadReport(data.report_id, format);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : `Failed to download ${format.toUpperCase()} report.`
      );
    } finally {
      setDownloading(null);
    }
  };

  const reportCards = [
    {
      format: 'html' as const,
      title: 'Self-Contained HTML Report',
      generator: 'report/builder.py (Jinja2 template)',
      description:
        'Full interactive standalone webpage with overall status banner, dual risk badges, ClamAV/VirusTotal section, categorized findings, linked evidence tables, timestamp evidence, warnings/errors, and limitations.',
      icon: FileCode2,
      buttonLabel: 'Download HTML Report',
    },
    {
      format: 'pdf' as const,
      title: 'Printable PDF Brief',
      generator: 'report/pdf_builder.py (ReportLab A4)',
      description:
        'Clean, shareable A4 forensic summary containing file hashes, assessment summary, categorized findings, module execution table, warnings/errors, confidence notes, limitations, and recommendations.',
      icon: FileText,
      buttonLabel: 'Download PDF Report',
    },
    {
      format: 'json' as const,
      title: 'Raw JSON Forensic Export',
      generator: 'core/schema.py dataclass serialization',
      description:
        'Machine-readable export preserving exact context, ModuleResult arrays, Evidence objects, Finding objects, and Assessment classifications for automated pipelines or archival.',
      icon: FileJson,
      buttonLabel: 'Download JSON Export',
    },
  ];

  return (
    <motion.div
      variants={STAGGER_CONTAINER}
      initial="hidden"
      animate="visible"
      className="space-y-6"
    >
      <motion.div
        variants={SECTION_VARIANTS}
        className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-[#171717]">
              Forensic Reports &amp; Exports
            </h2>
            <p className="mt-1 text-xs text-[#303030]/80">
              Generated directly by the Python backend report engines from genuine scan output.
            </p>
          </div>
          <div className="rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] px-3 py-2 text-right text-xs">
            <div className="font-semibold text-[#171717]">
              {data.context.original_name}
            </div>
            <div className="font-mono text-[11px] text-[#303030]">
              {data.context.detected_format.toUpperCase()} •{' '}
              {formatBytes(data.context.size)}
            </div>
          </div>
        </div>

        {error && (
          <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-[#171717] bg-[#303030] p-3.5 text-xs text-[#F0EFEA]">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </motion.div>

      <motion.div
        variants={STAGGER_CONTAINER}
        className="grid gap-5 lg:grid-cols-3"
      >
        {reportCards.map((card) => {
          const Icon = card.icon;
          const isBusy = downloading === card.format;
          return (
            <motion.div
              key={card.format}
              variants={STAGGER_ITEM}
              className="dt-card-hover flex flex-col justify-between rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md hover:border-[#303030]"
            >
              <div>
                <div className="mb-3 flex items-center justify-between">
                  <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-[#171717] text-[#F0EFEA]">
                    <Icon className="h-5 w-5" />
                  </div>
                  <span className="rounded border border-[#D0D0CC] bg-[#F0EFEA] px-2 py-0.5 font-mono text-[10px] uppercase text-[#303030]">
                    .{card.format}
                  </span>
                </div>
                <h3 className="text-sm font-semibold text-[#171717]">
                  {card.title}
                </h3>
                <div className="mt-0.5 font-mono text-[11px] text-[#303030]/80">
                  {card.generator}
                </div>
                <p className="mt-3 text-xs leading-relaxed text-[#303030]">
                  {card.description}
                </p>
              </div>

              <motion.button
                type="button"
                {...(downloading !== null ? {} : BUTTON_TAP_PROPS)}
                disabled={downloading !== null}
                onClick={() => handleDownload(card.format)}
                className="dt-btn-interactive mt-5 inline-flex w-full items-center justify-center gap-2 rounded-lg bg-[#171717] px-4 py-2.5 text-xs font-semibold text-[#F0EFEA] hover:bg-[#303030] hover:text-[#F0EFEA] disabled:cursor-not-allowed disabled:opacity-60"
              >
                {isBusy ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Generating…
                  </>
                ) : (
                  <>
                    <Download className="h-4 w-4" />
                    {card.buttonLabel}
                  </>
                )}
              </motion.button>
            </motion.div>
          );
        })}
      </motion.div>
    </motion.div>
  );
};
