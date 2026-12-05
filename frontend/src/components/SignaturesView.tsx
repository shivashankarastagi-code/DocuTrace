import React from 'react';
import { motion } from 'framer-motion';
import { FileKey2, HelpCircle, Info, MinusCircle } from 'lucide-react';
import type { AnalyzeResponse } from '../types/forensics';
import { STAGGER_CONTAINER, STAGGER_ITEM } from '../utils/motion';

interface SignaturesViewProps {
  data: AnalyzeResponse;
}

type CheckStatus =
  | 'Valid'
  | 'Invalid'
  | 'Warning'
  | 'Unknown'
  | 'Not present'
  | 'Not applicable'
  | 'Not checked';

interface SignatureCheckRow {
  name: string;
  status: CheckStatus;
  detail: string;
}

function badgeClassForStatus(status: CheckStatus): string {
  switch (status) {
    case 'Valid':
      return 'bg-[#171717] text-[#F0EFEA] border-[#171717]';
    case 'Warning':
      return 'bg-[#D0D0CC] text-[#171717] border-[#303030]/60';
    case 'Invalid':
      return 'bg-[#303030] text-[#F0EFEA] border-[#171717]';
    case 'Not applicable':
    case 'Not present':
      return 'bg-[#E2E1DC] text-[#303030]/75 border-[#D0D0CC]';
    case 'Not checked':
    case 'Unknown':
    default:
      return 'bg-[#F0EFEA] text-[#303030] border-[#303030]/50';
  }
}

export const SignaturesView: React.FC<SignaturesViewProps> = ({ data }) => {
  const fmt = (data.context.detected_format || '').toLowerCase();
  const isImage = fmt === 'jpeg' || fmt === 'png';

  // Check whether any signature evidence was actually emitted by the backend
  const sigEvidence = data.results
    .flatMap((r) => r.evidence)
    .find((ev) => ev.id.startsWith('pdf.sig'));

  const signaturePresenceStatus: CheckStatus = isImage
    ? 'Not applicable'
    : sigEvidence
    ? 'Warning'
    : 'Not checked';

  const checks: SignatureCheckRow[] = [
    {
      name: 'Signature presence',
      status: signaturePresenceStatus,
      detail: isImage
        ? `Not applicable to ${fmt.toUpperCase()} raster images.`
        : sigEvidence
        ? `Backend recorded signature indicator: ${JSON.stringify(sigEvidence.value)}.`
        : fmt === 'pdf'
        ? 'Not checked: PDF signature inspection (_analyze_signatures in analyzers/pdf_analyzer.py) is currently disabled in the backend.'
        : 'Not checked: DOCX XML signature inspection (xmlsig / _xmlsignatures) is not implemented in analyzers/docx_analyzer.py.',
    },
    {
      name: 'Cryptographic validity',
      status: isImage ? 'Not applicable' : 'Not checked',
      detail: isImage
        ? `Not applicable to ${fmt.toUpperCase()} files.`
        : 'Not implemented in the Python backend. DocuTrace does not compute or verify PKCS#7/CMS/XMLDSig cryptographic digests.',
    },
    {
      name: 'Signed byte range',
      status: isImage ? 'Not applicable' : 'Not checked',
      detail: isImage
        ? `Not applicable to ${fmt.toUpperCase()} files.`
        : fmt === 'pdf'
        ? 'Not implemented: PDF /ByteRange coverage is not verified by analyzers/pdf_analyzer.py.'
        : 'Not applicable / not checked for OOXML packages.',
    },
    {
      name: 'Document integrity (signature-bound)',
      status: isImage ? 'Not applicable' : 'Not checked',
      detail: isImage
        ? `Not applicable to ${fmt.toUpperCase()} files.`
        : 'Not checked: signature-bound digest integrity verification is not implemented in the backend.',
    },
    {
      name: 'Post-signature modification',
      status: isImage ? 'Not applicable' : 'Not checked',
      detail: isImage
        ? `Not applicable to ${fmt.toUpperCase()} files.`
        : 'Not checked: although PDF incremental updates (%%EOF counts) are inspected structurally, post-signature modification cannot be verified without active signature byte-range parsing.',
    },
    {
      name: 'Signer certificate information',
      status: isImage ? 'Not applicable' : 'Not checked',
      detail: isImage
        ? `Not applicable to ${fmt.toUpperCase()} files.`
        : 'Not implemented: X.509 certificate extraction (subject, issuer, serial, validity period) is not performed by the backend.',
    },
    {
      name: 'Certificate trust & revocation status',
      status: isImage ? 'Not applicable' : 'Not checked',
      detail: isImage
        ? `Not applicable to ${fmt.toUpperCase()} files.`
        : 'Not implemented: PKI trust-store chain validation, OCSP, and CRL checks are not performed.',
    },
    {
      name: 'Signing timestamp validation',
      status: isImage ? 'Not applicable' : 'Not checked',
      detail: isImage
        ? `Not applicable to ${fmt.toUpperCase()} files.`
        : 'Not implemented: RFC 3161 trusted timestamp token verification is not performed (only editable document metadata timestamps are inspected).',
    },
  ];

  return (
    <motion.div
      variants={STAGGER_CONTAINER}
      initial="hidden"
      animate="visible"
      className="space-y-6"
    >
      {/* Honest Capability Banner */}
      <motion.div
        variants={STAGGER_ITEM}
        className="rounded-xl border border-[#303030]/60 bg-[#E2E1DC] p-5"
      >
        <div className="flex items-start gap-3">
          <Info className="mt-0.5 h-5 w-5 shrink-0 text-[#171717]" />
          <div className="text-xs leading-relaxed text-[#303030]">
            <div className="font-semibold text-[#171717]">
              Digital Signature Verification — Backend Capability Disclosure
            </div>
            <p className="mt-1">
              In accordance with DocuTrace’s forensic accuracy rules, this screen reports only checks
              actually performed by the Python backend. Cryptographic signature verification, PKI chain
              validation, and RFC 3161 timestamp verification are <strong>not implemented</strong> in the
              current backend (and PDF <code className="font-mono text-[#171717]">_analyze_signatures</code> is
              inactive), so no check below is reported as Valid.
            </p>
          </div>
        </div>
      </motion.div>

      {/* Checks Table */}
      <motion.div
        variants={STAGGER_ITEM}
        className="rounded-xl border border-[#D0D0CC] bg-[#E2E1DC] p-5 shadow-md"
      >
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-[#D0D0CC] pb-3">
          <div className="flex items-center gap-2">
            <FileKey2 className="h-4 w-4 text-[#171717]" />
            <h2 className="text-base font-semibold text-[#171717]">
              Signature Verification Matrix ({fmt.toUpperCase()})
            </h2>
          </div>
          <span className="font-mono text-xs text-[#303030]">
            {data.context.original_name}
          </span>
        </div>

        <div className="space-y-3">
          {checks.map((row) => (
            <div
              key={row.name}
              className="flex flex-col justify-between gap-3 rounded-lg border border-[#D0D0CC] bg-[#F0EFEA] p-4 sm:flex-row sm:items-center"
            >
              <div className="min-w-0 flex-1">
                <div className="text-sm font-semibold text-[#171717]">
                  {row.name}
                </div>
                <p className="mt-1 text-xs leading-relaxed text-[#303030]/85">
                  {row.detail}
                </p>
              </div>
              <span
                className={`inline-flex shrink-0 items-center gap-1.5 self-start rounded-full border px-3 py-1 text-xs font-semibold sm:self-center ${badgeClassForStatus(
                  row.status
                )}`}
              >
                {row.status === 'Not applicable' ? (
                  <MinusCircle className="h-3.5 w-3.5" />
                ) : (
                  <HelpCircle className="h-3.5 w-3.5" />
                )}
                {row.status}
              </span>
            </div>
          ))}
        </div>
      </motion.div>
    </motion.div>
  );
};
