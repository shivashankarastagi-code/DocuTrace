import React, { useRef, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import {
  AlertCircle,
  CheckCircle2,
  File as FileIcon,
  HelpCircle,
  Loader2,
  Play,
  RefreshCw,
  Shield,
  Trash2,
  UploadCloud,
  XCircle,
} from 'lucide-react';
import type { AnalyzeResponse, HealthResponse } from '../types/forensics';
import {
  formatBytes,
  formatModuleName,
  getExpectedModulesForFile,
} from '../utils/forensics';
import {
  BUTTON_TAP_PROPS,
  EASE_PREMIUM,
  SECTION_VARIANTS,
  STAGGER_CONTAINER,
  STAGGER_ITEM,
} from '../utils/motion';
import { ModuleStatusBadge } from './StatusBadges';

interface UploadPanelProps {
  health: HealthResponse | null;
  selectedFile: File | null;
  onSelectFile: (file: File | null) => void;
  onRunAnalysis: () => void;
  isAnalyzing: boolean;
  uploadPhase: 'idle' | 'uploading' | 'processing';
  uploadProgress: { loaded: number; total: number } | null;
  apiError: string | null;
  lastResult: AnalyzeResponse | null;
  onOpenOverview: () => void;
}

const ACCEPTED_EXTENSIONS = ['pdf', 'docx', 'jpg', 'jpeg', 'png'];

export const UploadPanel: React.FC<UploadPanelProps> = ({
  health,
  selectedFile,
  onSelectFile,
  onRunAnalysis,
  isAnalyzing,
  uploadPhase,
  uploadProgress,
  apiError,
  lastResult,
  onOpenOverview,
}) => {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const maxMb = health?.max_upload_mb ?? 20;
  const maxBytes = health?.max_upload_bytes ?? 20 * 1024 * 1024;
  const supported = health?.supported_extensions ?? ACCEPTED_EXTENSIONS;

  const getClientValidation = (file: File | null) => {
    if (!file) return null;
    const ext = file.name.split('.').pop()?.toLowerCase() || '';
    const extSupported = supported.includes(ext);
    const empty = file.size === 0;
    const oversized = file.size > maxBytes;
    return { ext, extSupported, empty, oversized };
  };

  const validation = getClientValidation(selectedFile);

  const handleFiles = (files: FileList | null) => {
    if (!files || files.length === 0) return;
    onSelectFile(files[0]);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    if (isAnalyzing) return;
    handleFiles(e.dataTransfer.files);
  };

  const expectedModules = selectedFile
    ? getExpectedModulesForFile(
        selectedFile.name,
        Boolean(health?.virustotal_configured)
      )
    : [];

  const uploadPercent =
    uploadProgress && uploadProgress.total > 0
      ? Math.min(100, Math.round((uploadProgress.loaded / uploadProgress.total) * 100))
      : null;

  return (
    <div className="space-y-6">
      {/* Privacy & Constraint Banner */}
      <div className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-4">
        <div className="flex items-start gap-3">
          <Shield className="mt-0.5 h-5 w-5 shrink-0 text-[#171717]" />
          <div className="text-xs leading-relaxed text-[#303030]">
            <strong className="text-[#171717]">Local Forensic Processing:</strong>{' '}
            Uploaded bytes are validated by magic-byte signature, written to an isolated
            UUID temp path for analyzer execution, and deleted immediately afterward.
            {health?.virustotal_configured
              ? ' VirusTotal is enabled (SHA-256 hash only; file bytes are never uploaded).'
              : ' VirusTotal is disabled; no file data leaves this server.'}
          </div>
        </div>
      </div>

      {/* Upload Dropzone Card */}
      <div className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-6 shadow-md">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-lg font-semibold text-[#171717]">
              Document Upload
            </h2>
            <p className="text-xs text-[#303030]/80">
              Supported formats:{' '}
              <span className="font-mono text-[#171717]">
                {supported.map((s) => `.${s}`).join(', ')}
              </span>{' '}
              • Limit: <span className="font-mono text-[#171717]">{maxMb} MB</span>
            </p>
          </div>
        </div>

        <input
          ref={inputRef}
          type="file"
          accept=".pdf,.docx,.jpg,.jpeg,.png"
          className="hidden"
          onChange={(e) => {
            handleFiles(e.target.files);
            e.target.value = '';
          }}
        />

        <motion.div
          onDragOver={(e) => {
            e.preventDefault();
            if (!isAnalyzing) setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          onClick={() => {
            if (!isAnalyzing) inputRef.current?.click();
          }}
          animate={{ scale: isDragging ? 1.008 : 1 }}
          transition={{ duration: 0.16, ease: EASE_PREMIUM }}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if ((e.key === 'Enter' || e.key === ' ') && !isAnalyzing) {
              e.preventDefault();
              inputRef.current?.click();
            }
          }}
          className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-10 text-center transition-colors duration-200 ${
            isDragging
              ? 'border-[#171717] bg-[#D0D0CC]/50 shadow-inner'
              : 'border-[#D0D0CC] bg-[#F0EFEA] hover:border-[#303030] hover:bg-[#F0EFEA]/80'
          } ${isAnalyzing ? 'pointer-events-none opacity-70' : ''}`}
        >
          <motion.div
            animate={isDragging ? { y: -3, scale: 1.05 } : { y: 0, scale: 1 }}
            transition={{ duration: 0.18, ease: EASE_PREMIUM }}
            className="mb-3 flex h-12 w-12 items-center justify-center rounded-full border border-[#D0D0CC] bg-[#E2E1DC] text-[#171717]"
          >
            <UploadCloud className="h-6 w-6" />
          </motion.div>
          <p className="text-sm font-medium text-[#171717]">
            Drag &amp; drop a document here, or{' '}
            <span className="text-[#171717] underline underline-offset-4">
              browse local files
            </span>
          </p>
          <p className="mt-1.5 text-xs text-[#303030]/80">
            Extensions are never trusted alone—the backend verifies real file headers and DOCX structure.
          </p>
        </motion.div>

        {/* Selected File Preview & Pre-upload Validation */}
        <AnimatePresence>
          {selectedFile && validation && (
            <motion.div
              key={`${selectedFile.name}-${selectedFile.size}`}
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.2, ease: EASE_PREMIUM }}
              className="mt-5 rounded-xl border border-[#D0D0CC] bg-[#F0EFEA] p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-3 min-w-0">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-[#171717] text-[#F0EFEA]">
                    <FileIcon className="h-5 w-5" />
                  </div>
                  <div className="min-w-0">
                    <div className="truncate text-sm font-semibold text-[#171717]">
                      {selectedFile.name}
                    </div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-2 text-xs text-[#303030]/80">
                      <span className="font-mono">{formatBytes(selectedFile.size)}</span>
                      <span>•</span>
                      <span>
                        Declared extension:{' '}
                        <code className="text-[#171717]">
                          {validation.ext ? `.${validation.ext}` : '(none)'}
                        </code>
                      </span>
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={isAnalyzing}
                    onClick={() => inputRef.current?.click()}
                    className="dt-btn-interactive inline-flex items-center gap-1.5 rounded-lg border border-[#D0D0CC] bg-[#E2E1DC] px-3 py-1.5 text-xs font-medium text-[#303030] hover:border-[#303030] hover:bg-[#D0D0CC]/60 disabled:opacity-50"
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    Replace
                  </button>
                  <button
                    type="button"
                    disabled={isAnalyzing}
                    onClick={() => onSelectFile(null)}
                    className="dt-btn-interactive inline-flex items-center gap-1.5 rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] px-3 py-1.5 text-xs font-medium text-[#303030] hover:border-[#303030] disabled:opacity-50"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Remove
                  </button>
                </div>
              </div>

              {/* Client-side pre-flight warnings (server still enforces authoritatively) */}
              {(validation.empty || !validation.extSupported || validation.oversized) && (
                <div className="mt-3 flex items-start gap-2 rounded-lg border border-[#303030] bg-[#E2E1DC] p-3 text-xs text-[#171717]">
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                  <div>
                    {validation.empty && (
                      <p>This file is 0 bytes and will fail backend signature validation.</p>
                    )}
                    {!validation.extSupported && (
                      <p>
                        Extension <code className="font-mono">.{validation.ext || 'none'}</code> is not in the supported list ({supported.join(', ')}). Submitting will trigger backend rejection feedback.
                      </p>
                    )}
                    {validation.oversized && (
                      <p>
                        File size ({formatBytes(selectedFile.size)}) exceeds the configured {maxMb} MB ceiling. Submitting will return a backend validation or HTTP 413 error.
                      </p>
                    )}
                  </div>
                </div>
              )}

              {/* Action Bar */}
              <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-[#D0D0CC] pt-4">
                <div className="text-xs text-[#303030]/80">
                  {expectedModules.length > 0
                    ? `Planned pipeline: ${expectedModules.map((m) => m.label).join(' → ')}`
                    : 'Upload will be validated by the backend security validator first.'}
                </div>

                <motion.button
                  type="button"
                  {...(isAnalyzing ? {} : BUTTON_TAP_PROPS)}
                  disabled={isAnalyzing}
                  onClick={onRunAnalysis}
                  className="dt-btn-interactive inline-flex items-center gap-2 rounded-lg bg-[#171717] px-5 py-2.5 text-sm font-semibold text-[#F0EFEA] shadow-sm hover:bg-[#303030] hover:text-[#F0EFEA] disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {isAnalyzing ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      {uploadPhase === 'uploading'
                        ? 'Uploading Bytes…'
                        : 'Running Forensic Pipeline…'}
                    </>
                  ) : (
                    <>
                      <Play className="h-4 w-4" />
                      Run Forensic Analysis
                    </>
                  )}
                </motion.button>
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        {/* API / Network Error */}
        <AnimatePresence>
          {apiError && (
            <motion.div
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18 }}
              className="mt-4 flex items-start gap-3 rounded-xl border border-[#171717] bg-[#303030] p-4 text-sm text-[#F0EFEA]"
            >
              <XCircle className="mt-0.5 h-5 w-5 shrink-0" />
              <div>
                <div className="font-semibold">Upload / Analysis Error</div>
                <p className="mt-1 text-xs leading-relaxed text-[#E2E1DC]">{apiError}</p>
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </div>

      {/* Screen D: Real Analysis Experience (No fake progress percentages!) */}
      {(isAnalyzing || lastResult) && (
        <motion.div
          variants={SECTION_VARIANTS}
          initial="hidden"
          animate="visible"
          className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-6 shadow-md"
        >
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold text-[#171717]">
                Pipeline Execution Status
              </h3>
              <p className="text-xs text-[#303030]/80">
                {isAnalyzing
                  ? uploadPhase === 'uploading'
                    ? 'Transferring exact file bytes to the Python backend.'
                    : 'Executing sequential Python pipeline on the server (completion statuses arrive when the pipeline finishes).'
                  : `Completed inspection for ${lastResult?.context.original_name}`}
              </p>
            </div>

            {!isAnalyzing && lastResult && (
              <motion.button
                type="button"
                {...BUTTON_TAP_PROPS}
                onClick={onOpenOverview}
                className="dt-btn-interactive inline-flex items-center gap-2 rounded-lg bg-[#171717] px-4 py-2 text-xs font-semibold text-[#F0EFEA] hover:bg-[#303030] hover:text-[#F0EFEA]"
              >
                View Results Dashboard
              </motion.button>
            )}
          </div>

          {/* Real byte-transfer progress bar during upload ONLY */}
          {isAnalyzing && uploadPhase === 'uploading' && uploadPercent !== null && (
            <div className="mb-5 rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-4">
              <div className="mb-2 flex items-center justify-between text-xs text-[#303030]">
                <span>Uploading file payload</span>
                <span className="font-mono">
                  {formatBytes(uploadProgress!.loaded)} /{' '}
                  {formatBytes(uploadProgress!.total)} ({uploadPercent}%)
                </span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-[#D0D0CC]">
                <div
                  className="h-full rounded-full bg-[#171717] transition-all duration-150"
                  style={{ width: `${uploadPercent}%` }}
                />
              </div>
            </div>
          )}

          {/* Honest indeterminate server-processing indicator */}
          {isAnalyzing && uploadPhase === 'processing' && (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              className="mb-5 flex items-center gap-3 rounded-lg border border-[#303030] bg-[#F0EFEA] p-4 text-xs text-[#303030]"
            >
              <Loader2 className="h-4 w-4 shrink-0 animate-spin text-[#171717]" />
              <div>
                <div className="font-semibold text-[#171717]">
                  Server forensic pipeline active
                </div>
                <div className="mt-0.5 text-[#303030]/80">
                  The backend executes validation, ClamAV stream scanning, and format
                  analyzers synchronously and returns all module results together.
                </div>
              </div>
            </motion.div>
          )}

          {/* While analyzing, show planned sequence without fake completion */}
          {isAnalyzing && (
            <motion.div
              variants={STAGGER_CONTAINER}
              initial="hidden"
              animate="visible"
              className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3"
            >
              {expectedModules.map((mod) => (
                <motion.div
                  key={mod.id}
                  variants={STAGGER_ITEM}
                  className="rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-3.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-[#171717]">
                      {mod.label}
                    </span>
                    <span className="inline-flex items-center gap-1 rounded-full border border-[#D0D0CC] bg-[#E2E1DC] px-2 py-0.5 text-[10px] font-semibold uppercase text-[#303030]">
                      Queued / Running
                    </span>
                  </div>
                  <p className="mt-1.5 text-[11px] text-[#303030]/80">
                    {mod.description}
                  </p>
                </motion.div>
              ))}
            </motion.div>
          )}

          {/* After completion, show exact ModuleResult statuses, warnings, and errors */}
          {!isAnalyzing && lastResult && (
            <div className="space-y-3">
              <motion.div
                variants={STAGGER_CONTAINER}
                initial="hidden"
                animate="visible"
                className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3"
              >
                {lastResult.results.map((mod) => (
                  <motion.div
                    key={mod.module}
                    variants={STAGGER_ITEM}
                    className="flex flex-col justify-between rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-4"
                  >
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-sm font-semibold text-[#171717]">
                          {formatModuleName(mod.module)}
                        </span>
                        <ModuleStatusBadge status={mod.status} />
                      </div>
                      <div className="mt-2 flex gap-3 font-mono text-[11px] text-[#303030]/80">
                        <span>{mod.evidence.length} evidence</span>
                        <span>•</span>
                        <span>{mod.findings.length} findings</span>
                      </div>
                    </div>

                    {mod.errors.length > 0 && (
                      <div className="mt-3 rounded border border-[#171717] bg-[#303030] p-2 text-[11px] text-[#F0EFEA]">
                        {mod.errors.map((err, i) => (
                          <div key={i}>{err}</div>
                        ))}
                      </div>
                    )}

                    {mod.warnings.length > 0 && mod.errors.length === 0 && (
                      <div className="mt-3 rounded border border-[#D0D0CC] bg-[#E2E1DC] p-2 text-[11px] text-[#303030]">
                        {mod.warnings[0]}
                        {mod.warnings.length > 1 &&
                          ` (+${mod.warnings.length - 1} more warning)`}
                      </div>
                    )}
                  </motion.div>
                ))}
              </motion.div>

              <div className="flex items-center gap-2 pt-1 text-xs text-[#303030]">
                {lastResult.results.some((r) => r.status === 'failed') ? (
                  <>
                    <AlertCircle className="h-4 w-4 text-[#171717]" />
                    <span>
                      One or more modules failed or validation stopped early. Review warnings/errors above or in the dashboard.
                    </span>
                  </>
                ) : (
                  <>
                    <CheckCircle2 className="h-4 w-4 text-[#171717]" />
                    <span>
                      Pipeline completed. Use the sidebar to inspect Overview, Evidence, Metadata, Timestamps, Malware Scan, and Reports.
                    </span>
                  </>
                )}
              </div>
            </div>
          )}
        </motion.div>
      )}

      {/* Empty guidance when nothing analyzed yet */}
      {!isAnalyzing && !lastResult && !selectedFile && (
        <div className="flex items-center gap-3 rounded-xl border border-[#D0D0CC] bg-[#E2E1DC]/70 p-4 text-xs text-[#303030]">
          <HelpCircle className="h-4 w-4 shrink-0 text-[#171717]" />
          <span>
            Select or drag any PDF, DOCX, JPEG, or PNG document above to run the full forensic inspection pipeline.
          </span>
        </div>
      )}
    </div>
  );
};
