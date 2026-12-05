import React from 'react';
import { motion } from 'framer-motion';
import {
  ArrowRight,
  Clock,
  FileSearch,
  FileText,
  Lock,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import type { HealthResponse } from '../types/forensics';
import {
  BUTTON_TAP_PROPS,
  EASE_PREMIUM,
  STAGGER_CONTAINER,
  STAGGER_ITEM,
} from '../utils/motion';

interface LandingPageProps {
  onEnterWorkspace: () => void;
  health: HealthResponse | null;
}

const CAPABILITIES = [
  {
    icon: ShieldCheck,
    title: 'ClamAV Signature Scanning',
    detail:
      'Streams uploaded file bytes to an isolated ClamAV daemon via INSTREAM—never executing documents or trusting extensions.',
  },
  {
    icon: FileSearch,
    title: 'Structural & Content Inspection',
    detail:
      'Inspects PDF JavaScript/actions/embedded files, DOCX OOXML macros/tracked changes/external relationships, and PNG chunk trees.',
  },
  {
    icon: Clock,
    title: 'Honest Timestamp & Metadata Forensics',
    detail:
      'Cross-checks PDF Info vs XMP, DOCX core properties, and JPEG EXIF while clearly separating recorded values from verified events.',
  },
  {
    icon: FileText,
    title: 'Explainable Multi-Format Reports',
    detail:
      'Generates self-contained HTML, structured JSON, and printable PDF reports—including explicit “What this tool cannot prove” boundaries.',
  },
];

export const LandingPage: React.FC<LandingPageProps> = ({
  onEnterWorkspace,
  health,
}) => {
  return (
    <div className="relative min-h-screen overflow-hidden bg-transparent text-[#303030]">
      {/* Top Navigation */}
      <header className="relative z-10 border-b border-[#303030] bg-[#171717]/95 backdrop-blur-sm">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-[#D0D0CC]/30 bg-[#303030] text-[#F0EFEA]">
              <FileSearch className="h-5 w-5" />
            </div>
            <div>
              <span className="text-lg font-semibold tracking-tight text-[#F0EFEA]">
                DocuTrace
              </span>
              <p className="text-xs text-[#D0D0CC]">
                Explainable Document Forensics
              </p>
            </div>
          </div>

          <div className="flex items-center gap-4">
            <div className="hidden items-center gap-2 rounded-full border border-[#D0D0CC]/25 bg-[#303030] px-3 py-1.5 text-xs sm:flex">
              <span
                className={`h-2 w-2 rounded-full ${
                  health?.clamav.reachable
                    ? 'bg-[#F0EFEA]'
                    : 'bg-[#D0D0CC]/50'
                }`}
              />
              <span className="text-[#E2E1DC]">
                {health
                  ? health.clamav.reachable
                    ? 'Engine & ClamAV Ready'
                    : 'Engine Ready (ClamAV Offline)'
                  : 'Checking Backend…'}
              </span>
            </div>

            <motion.button
              type="button"
              {...BUTTON_TAP_PROPS}
              onClick={onEnterWorkspace}
              className="dt-btn-interactive inline-flex items-center gap-2 rounded-lg bg-[#F0EFEA] px-4 py-2 text-sm font-medium text-[#171717] shadow-sm hover:bg-[#E2E1DC] hover:text-[#171717] focus:outline-none focus:ring-2 focus:ring-[#D0D0CC]"
            >
              Open Workspace
              <ArrowRight className="h-4 w-4" />
            </motion.button>
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <main className="relative z-10 mx-auto max-w-6xl px-6 pb-20 pt-14 md:pt-20">
        <div className="grid gap-12 lg:grid-cols-12 lg:items-center">
          <motion.div
            initial={{ opacity: 0, y: 14 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.38, ease: EASE_PREMIUM }}
            className="lg:col-span-7"
          >
            <div className="mb-5 inline-flex items-center gap-2 rounded-full border border-[#D0D0CC] bg-[#E2E1DC] px-3.5 py-1 text-xs font-medium text-[#303030]">
              <Lock className="h-3.5 w-3.5 text-[#171717]" />
              Local-First Security &amp; Integrity Triage
            </div>

            <h1 className="text-3xl font-bold leading-tight tracking-tight text-[#171717] sm:text-5xl">
              Transparent security and forensic inspection for untrusted documents.
            </h1>

            <p className="mt-5 max-w-2xl text-base leading-relaxed text-[#303030]/85 sm:text-lg">
              DocuTrace inspects <strong className="text-[#171717]">PDF</strong>,{' '}
              <strong className="text-[#171717]">DOCX</strong>,{' '}
              <strong className="text-[#171717]">JPEG</strong>, and{' '}
              <strong className="text-[#171717]">PNG</strong> files locally—combining
              ClamAV signature scanning with deep structural, metadata, and incremental
              revision checks without fabricating certainty.
            </p>

            <div className="mt-8 flex flex-wrap items-center gap-4">
              <motion.button
                type="button"
                {...BUTTON_TAP_PROPS}
                onClick={onEnterWorkspace}
                className="dt-btn-interactive inline-flex items-center gap-2.5 rounded-lg bg-[#171717] px-6 py-3.5 text-sm font-semibold text-[#F0EFEA] shadow-md hover:bg-[#303030] hover:text-[#F0EFEA] focus:outline-none focus:ring-2 focus:ring-[#303030]"
              >
                Start Document Analysis
                <ArrowRight className="h-4 w-4" />
              </motion.button>

              <div className="dt-ui-breathe dt-shadow-breathe-subtle flex items-center gap-2 rounded-lg border border-[#D0D0CC] bg-[#E2E1DC] px-4 py-3 text-xs text-[#303030]" style={{ '--dt-dur': '7.6s' } as React.CSSProperties}>
                <Sparkles className="h-4 w-4 text-[#171717]" />
                <span>
                  Max upload: {health?.max_upload_mb ?? 20} MB • Magic-byte validated
                </span>
              </div>
            </div>
          </motion.div>

          {/* Compact Pipeline Preview Card (selective subtle float + breathing) */}
          <motion.div
            initial={{ opacity: 0, y: 16 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.42, delay: 0.08, ease: EASE_PREMIUM }}
            className="lg:col-span-5"
          >
            <div
              className="dt-ui-float dt-shadow-breathe rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-6 shadow-xl"
              style={{ '--dt-dur': '7.4s' } as React.CSSProperties}
            >
              <div className="mb-4 flex items-center justify-between border-b border-[#D0D0CC] pb-3">
                <span className="text-xs font-semibold uppercase tracking-wider text-[#303030]">
                  Forensic Engine Contract
                </span>
                <span className="rounded bg-[#171717] px-2 py-0.5 font-mono text-[11px] text-[#F0EFEA]">
                  Python Pipeline
                </span>
              </div>

              <ol className="space-y-3 text-sm">
                {[
                  {
                    step: '01',
                    title: 'Magic-Byte & Package Validation',
                    desc: 'Rejects disguised extensions and verifies DOCX ZIP structure in memory.',
                  },
                  {
                    step: '02',
                    title: 'Antivirus Stream Scan',
                    desc: 'Scans file bytes through ClamAV; unavailable scanners report incomplete.',
                  },
                  {
                    step: '03',
                    title: 'Format-Specific Analyzers',
                    desc: 'Extracts metadata, incremental PDF revisions, macros, and EXIF/PNG chunks.',
                  },
                  {
                    step: '04',
                    title: 'Evidence-Linked Risk Rules',
                    desc: 'Separates malware risk from integrity concern with explicit limitations.',
                  },
                ].map((item) => (
                  <li
                    key={item.step}
                    className="flex gap-3 rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-3"
                  >
                    <span className="font-mono text-xs font-bold text-[#171717]">
                      {item.step}
                    </span>
                    <div>
                      <div className="font-medium text-[#171717]">{item.title}</div>
                      <div className="mt-0.5 text-xs text-[#303030]/80">{item.desc}</div>
                    </div>
                  </li>
                ))}
              </ol>
            </div>
          </motion.div>
        </div>

        {/* Forensic Capabilities Grid */}
        <section className="mt-16">
          <div className="mb-6 flex items-baseline justify-between">
            <h2 className="text-xl font-semibold text-[#171717]">
              Core Forensic Capabilities
            </h2>
            <span className="text-xs text-[#303030]/80">
              Evidence-first • Never claims “100% safe” or “definitely forged”
            </span>
          </div>

          <motion.div
            variants={STAGGER_CONTAINER}
            initial="hidden"
            whileInView="visible"
            viewport={{ once: true, amount: 0.15 }}
            className="grid gap-5 sm:grid-cols-2 lg:grid-cols-4"
          >
            {CAPABILITIES.map((cap, idx) => {
              const Icon = cap.icon;
              return (
                <motion.div
                  key={cap.title}
                  variants={STAGGER_ITEM}
                  className={`rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md transition-colors hover:border-[#303030] ${
                    idx % 2 === 0 ? 'dt-ui-breathe dt-shadow-breathe-subtle' : ''
                  }`}
                  style={
                    idx % 2 === 0
                      ? ({
                          '--dt-dur': `${6.8 + idx * 0.7}s`,
                          '--dt-delay': `${-idx * 1.6}s`,
                        } as React.CSSProperties)
                      : undefined
                  }
                >
                  <div className="mb-3 flex h-9 w-9 items-center justify-center rounded-lg bg-[#171717] text-[#F0EFEA]">
                    <Icon className="h-5 w-5" />
                  </div>
                  <h3 className="text-sm font-semibold text-[#171717]">
                    {cap.title}
                  </h3>
                  <p className="mt-2 text-xs leading-relaxed text-[#303030]/85">
                    {cap.detail}
                  </p>
                </motion.div>
              );
            })}
          </motion.div>
        </section>
      </main>
    </div>
  );
};
