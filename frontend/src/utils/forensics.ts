import type {
  Assessment,
  Evidence,
  Finding,
  FindingCategory,
  IntegrityConcern,
  MalwareRisk,
  ModuleResult,
  ModuleStatus,
  OverallStatus,
  Severity,
} from '../types/forensics';

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatModuleName(module: string): string {
  const map: Record<string, string> = {
    validator: 'Upload Validator',
    clamav_scan: 'ClamAV Antivirus',
    virustotal: 'VirusTotal Reputation',
    pdf_analyzer: 'PDF Forensic Analyzer',
    pdf_metadata: 'PDF Forensic Analyzer',
    docx_analyzer: 'DOCX Package Analyzer',
    image_analyzer: 'Image Metadata Analyzer',
  };
  return map[module] || module.replace(/_/g, ' ');
}

export function formatEvidenceValue(value: unknown): string {
  if (value === null || value === undefined) return '(empty)';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (typeof value === 'string' || typeof value === 'number') return String(value);

  if (typeof value === 'object' && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    // Handle analyzers/timestamps.py { raw, readable, parse_error }
    if ('raw' in obj && 'readable' in obj) {
      const readable = obj.readable ? String(obj.readable) : '';
      const raw = obj.raw ? String(obj.raw) : '';
      const err = obj.parse_error ? String(obj.parse_error) : '';
      if (readable && raw && readable !== raw) return `${readable} (raw: ${raw})`;
      if (readable) return readable;
      if (raw && err) return `${raw} (parse error: ${err})`;
      if (raw) return raw;
      return '(empty)';
    }
    try {
      return JSON.stringify(value, null, 2);
    } catch {
      return String(value);
    }
  }

  if (Array.isArray(value)) {
    if (value.length === 0) return '(none)';
    if (value.every((v) => typeof v === 'string' || typeof v === 'number')) {
      return value.join(', ');
    }
    try {
      return JSON.stringify(value, null, 2);
    } catch {
      return String(value);
    }
  }

  return String(value);
}

/**
 * Styling helpers — strictly enforcing that muted crimson (#B9414B)
 * is ONLY used for malware detection.
 */
export function getOverallStatusStyle(status: OverallStatus): {
  bg: string;
  border: string;
  text: string;
  badgeBg: string;
  isMalware: boolean;
} {
  switch (status) {
    case 'Known threat detected':
      return {
        bg: 'bg-[#B9414B]/12',
        border: 'border-[#B9414B]',
        text: 'text-[#171717]',
        badgeBg: 'bg-[#B9414B] text-[#F0EFEA]',
        isMalware: true,
      };
    case 'Suspicious elements found':
      return {
        bg: 'bg-[#E2E1DC]',
        border: 'border-[#171717]',
        text: 'text-[#171717]',
        badgeBg: 'bg-[#303030] text-[#F0EFEA]',
        isMalware: false,
      };
    case 'Analysis incomplete':
      return {
        bg: 'bg-[#E2E1DC]',
        border: 'border-[#303030]/60',
        text: 'text-[#303030]',
        badgeBg: 'bg-[#303030] text-[#F0EFEA]',
        isMalware: false,
      };
    case 'No known threat detected':
      return {
        bg: 'bg-[#E2E1DC]',
        border: 'border-[#D0D0CC]',
        text: 'text-[#171717]',
        badgeBg: 'bg-[#171717] text-[#F0EFEA]',
        isMalware: false,
      };
    case 'Unable to determine':
    default:
      return {
        bg: 'bg-[#F0EFEA]',
        border: 'border-[#D0D0CC]',
        text: 'text-[#303030]',
        badgeBg: 'bg-[#D0D0CC] text-[#171717]',
        isMalware: false,
      };
  }
}

export function getMalwareRiskMeta(risk: MalwareRisk): {
  label: string;
  classes: string;
  isDetected: boolean;
} {
  switch (risk) {
    case 'detected':
      return {
        label: 'Known threat detected',
        classes: 'bg-[#B9414B]/15 border-[#B9414B] text-[#171717]',
        isDetected: true,
      };
    case 'no_known_threat':
      return {
        label: 'No known threat',
        classes: 'bg-[#E2E1DC] border-[#D0D0CC] text-[#171717]',
        isDetected: false,
      };
    case 'unknown':
    default:
      return {
        label: 'Unknown',
        classes: 'bg-[#F0EFEA] border-[#D0D0CC] text-[#303030]',
        isDetected: false,
      };
  }
}

export function getIntegrityConcernMeta(concern: IntegrityConcern): {
  label: string;
  classes: string;
} {
  switch (concern) {
    case 'high':
      return {
        label: 'High concern',
        classes: 'bg-[#303030] border-[#171717] text-[#F0EFEA]',
      };
    case 'medium':
      return {
        label: 'Medium concern',
        classes: 'bg-[#E2E1DC] border-[#171717] text-[#171717]',
      };
    case 'low':
      return {
        label: 'Low concern',
        classes: 'bg-[#E2E1DC] border-[#303030]/50 text-[#303030]',
      };
    case 'none':
    default:
      return {
        label: 'No concern',
        classes: 'bg-[#E2E1DC] border-[#D0D0CC] text-[#303030]',
      };
  }
}

export function getSeverityStyle(
  severity: Severity,
  category?: FindingCategory
): string {
  // Crimson reserved strictly for malware findings with non-info severity
  if (category === 'malware' && severity !== 'info') {
    return 'bg-[#B9414B] text-[#F0EFEA] border-[#B9414B]';
  }
  switch (severity) {
    case 'high':
      return 'bg-[#171717] text-[#F0EFEA] border-[#171717]';
    case 'medium':
      return 'bg-[#303030] text-[#F0EFEA] border-[#303030]';
    case 'low':
      return 'bg-[#D0D0CC] text-[#171717] border-[#303030]/40';
    case 'info':
    default:
      return 'bg-[#F0EFEA] text-[#303030] border-[#D0D0CC]';
  }
}

export function getModuleStatusStyle(status: ModuleStatus): string {
  switch (status) {
    case 'completed':
      return 'bg-[#171717] text-[#F0EFEA] border-[#171717]';
    case 'partial':
      return 'bg-[#D0D0CC] text-[#171717] border-[#303030]/60';
    case 'failed':
      return 'bg-[#303030] text-[#F0EFEA] border-[#171717]';
    case 'skipped':
    default:
      return 'bg-[#F0EFEA] text-[#303030]/75 border-[#D0D0CC]';
  }
}

export function getCategoryLabel(category: FindingCategory | string): string {
  const labels: Record<string, string> = {
    malware: 'Malware & Active Risk',
    integrity: 'Integrity & Structure',
    content: 'Document Content',
    metadata: 'Metadata',
    info: 'Informational',
    scan_status: 'Antivirus Scan Status',
  };
  return labels[category] || category;
}

export function collectAllLimitations(results: ModuleResult[]): {
  source: string;
  text: string;
}[] {
  const items: { source: string; text: string }[] = [];
  const seen = new Set<string>();

  for (const r of results) {
    for (const ev of r.evidence) {
      if (ev.cannot_prove) {
        const key = `${ev.label}: ${ev.cannot_prove}`;
        if (!seen.has(key)) {
          seen.add(key);
          items.push({ source: ev.label, text: ev.cannot_prove });
        }
      }
    }
    for (const f of r.findings) {
      if (f.limitations) {
        const key = `${f.title}: ${f.limitations}`;
        if (!seen.has(key)) {
          seen.add(key);
          items.push({ source: f.title, text: f.limitations });
        }
      }
    }
  }
  return items;
}

export interface TimestampRow {
  id: string;
  timestampType: string;
  rawValue: string;
  normalizedValue: string | null;
  source: string;
  module: string;
  editable: boolean;
  verification: Evidence['verification'];
  warning: string | null;
  canProve: string;
  cannotProve: string;
}

function tryNormalizeExifDate(raw: string): string | null {
  // EXIF standard format: "YYYY:MM:DD HH:MM:SS"
  const m = raw.trim().match(/^(\d{4}):(\d{2}):(\d{2})\s+(\d{2}:\d{2}:\d{2})(.*)$/);
  if (m) {
    const [, y, mo, d, t, rest] = m;
    return `${y}-${mo}-${d}T${t}${rest.trim()}`;
  }
  return null;
}

function tryNormalizeIsoDate(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const normalized = trimmed.endsWith('Z') ? `${trimmed.slice(0, -1)}+00:00` : trimmed;
  const parsed = Date.parse(normalized);
  if (Number.isNaN(parsed)) return null;
  return normalized;
}

export function extractTimestampRows(results: ModuleResult[]): TimestampRow[] {
  const rows: TimestampRow[] = [];

  for (const result of results) {
    for (const item of result.evidence) {
      const labelLower = item.label.toLowerCase();
      const isTimestampLabel =
        labelLower.includes('date') ||
        labelLower.includes('time') ||
        labelLower.includes('created') ||
        labelLower.includes('modified');

      const isNameRow =
        labelLower.includes('by') &&
        (labelLower.includes('modified') || labelLower.includes('created'));

      // Exclude "Recorded Editing Time (Minutes)" duration metric from timestamps if desired?
      // Keep it only if clearly labeled; actually total_time is a duration in minutes, not a timestamp.
      const isDuration = labelLower.includes('editing time');

      if (!isTimestampLabel || isNameRow || isDuration) continue;

      const val = item.value;
      if (val && typeof val === 'object' && !Array.isArray(val)) {
        const obj = val as Record<string, unknown>;

        // Case 1: analyzers/timestamps.py dict { raw, readable, parse_error }
        if ('raw' in obj && 'readable' in obj) {
          rows.push({
            id: item.id,
            timestampType: item.label,
            rawValue: obj.raw ? String(obj.raw) : '(empty)',
            normalizedValue: obj.readable ? String(obj.readable) : null,
            source: item.source,
            module: result.module,
            editable: item.editable,
            verification: item.verification,
            warning: obj.parse_error ? String(obj.parse_error) : null,
            canProve: item.can_prove,
            cannotProve: item.cannot_prove,
          });
          continue;
        }

        // Case 2: image_analyzer.py EXIF dates dict { DateTime, DateTimeOriginal, DateTimeDigitized }
        if (
          'DateTime' in obj ||
          'DateTimeOriginal' in obj ||
          'DateTimeDigitized' in obj
        ) {
          for (const key of ['DateTimeOriginal', 'DateTimeDigitized', 'DateTime']) {
            const subVal = obj[key];
            if (subVal !== null && subVal !== undefined && String(subVal).trim() !== '') {
              const rawStr = String(subVal);
              rows.push({
                id: `${item.id}.${key}`,
                timestampType: `EXIF ${key}`,
                rawValue: rawStr,
                normalizedValue: tryNormalizeExifDate(rawStr),
                source: `${item.source} (${key})`,
                module: result.module,
                editable: item.editable,
                verification: item.verification,
                warning: null,
                canProve: item.can_prove,
                cannotProve: item.cannot_prove,
              });
            }
          }
          continue;
        }
      }

      // Case 3: Plain string timestamp (e.g. DOCX core.xml)
      const rawStr = val !== null && val !== undefined ? String(val) : '(empty)';
      rows.push({
        id: item.id,
        timestampType: item.label,
        rawValue: rawStr,
        normalizedValue: tryNormalizeIsoDate(rawStr),
        source: item.source,
        module: result.module,
        editable: item.editable,
        verification: item.verification,
        warning: null,
        canProve: item.can_prove,
        cannotProve: item.cannot_prove,
      });
    }
  }

  return rows;
}

export interface MetadataSections {
  available: Evidence[];
  missingFindings: Finding[];
  missingFieldsNote: string[];
  suspicious: Finding[];
  unsupportedWarnings: { module: string; message: string }[];
}

const METADATA_EVIDENCE_PREFIXES = [
  'pdf.info.',
  'pdf.xmp.',
  'docx.core.',
  'docx.app.',
  'image.jpeg.exif',
  'image.jpeg.dimensions',
  'image.png.dimensions',
  'image.png.text_metadata',
  'image.png.chunks',
  'validator.file_signature',
];

const SUSPICIOUS_METADATA_FINDING_IDS = new Set([
  'pdf.metadata.mod_before_creation',
  'pdf.metadata.mod_before_creation.xmp',
  'docx.meta.modified_before_created',
  'docx.meta.author_mismatch',
  'image.jpeg.date_inconsistent',
  'image.jpeg.software_editor',
  'image.jpeg.gps_present',
]);

const MISSING_METADATA_FINDING_IDS = new Set([
  'pdf.metadata.missing_fields',
  'image.jpeg.no_exif',
  'image.png.no_text_metadata',
]);

export function extractMetadataSections(
  results: ModuleResult[],
  detectedFormat: string
): MetadataSections {
  const available: Evidence[] = [];
  const missingFindings: Finding[] = [];
  const suspicious: Finding[] = [];
  const unsupportedWarnings: { module: string; message: string }[] = [];
  const presentIds = new Set<string>();

  for (const r of results) {
    for (const ev of r.evidence) {
      if (
        METADATA_EVIDENCE_PREFIXES.some((p) => ev.id.startsWith(p)) &&
        ev.id !== 'image.jpeg.exif_present' &&
        ev.id !== 'image.png.no_text_metadata'
      ) {
        available.push(ev);
        presentIds.add(ev.id);
      }
      // PNG eXIf raw block is detected by presence/length only, not parsed into tags
      if (
        ev.id === 'image.png.text_metadata' &&
        Array.isArray(ev.value) &&
        ev.value.some((v) => String(v).startsWith('eXIf block present'))
      ) {
        unsupportedWarnings.push({
          module: r.module,
          message:
            'PNG contains a raw eXIf chunk; the backend records its presence and byte length but does not parse internal TIFF EXIF tags.',
        });
      }
    }

    for (const f of r.findings) {
      if (MISSING_METADATA_FINDING_IDS.has(f.id)) {
        missingFindings.push(f);
      } else if (
        SUSPICIOUS_METADATA_FINDING_IDS.has(f.id) ||
        f.id.startsWith('pdf.metadata.xmp_disagree.') ||
        (f.category === 'metadata' && f.severity !== 'info')
      ) {
        suspicious.push(f);
      } else if (f.id === 'pdf.metadata.encrypted') {
        unsupportedWarnings.push({
          module: r.module,
          message: f.detail,
        });
      }
    }

    for (const w of r.warnings) {
      const lower = w.toLowerCase();
      if (
        lower.includes('xmp') ||
        lower.includes('metadata') ||
        lower.includes('exif') ||
        lower.includes('core.xml') ||
        lower.includes('app.xml') ||
        lower.includes('password') ||
        lower.includes('date')
      ) {
        unsupportedWarnings.push({ module: r.module, message: w });
      }
    }
  }

  // Note standard DOCX properties absent when DOCX analyzer succeeded
  const missingFieldsNote: string[] = [];
  if (detectedFormat === 'docx') {
    const docxResult = results.find((r) => r.module === 'docx_analyzer');
    if (docxResult && (docxResult.status === 'completed' || docxResult.status === 'partial')) {
      const expectedDocx: [string, string][] = [
        ['docx.core.creator', 'Creator (Author)'],
        ['docx.core.last_modified_by', 'Last Modified By'],
        ['docx.core.created', 'Created Timestamp'],
        ['docx.core.modified', 'Modified Timestamp'],
        ['docx.core.title', 'Document Title'],
        ['docx.app.application', 'Creating Application'],
      ];
      for (const [id, label] of expectedDocx) {
        if (!presentIds.has(id)) missingFieldsNote.push(label);
      }
    }
  }

  return {
    available,
    missingFindings,
    missingFieldsNote,
    suspicious,
    unsupportedWarnings,
  };
}

export function getExpectedModulesForFile(
  filename: string,
  virustotalConfigured: boolean
): { id: string; label: string; description: string }[] {
  const ext = filename.split('.').pop()?.toLowerCase() || '';
  const modules: { id: string; label: string; description: string }[] = [
    {
      id: 'validator',
      label: 'Upload Validator',
      description: 'Magic-byte signature, extension match, and upload ceiling check',
    },
    {
      id: 'clamav_scan',
      label: 'ClamAV Antivirus',
      description: 'Signature-based malware stream scan via clamd',
    },
  ];

  if (virustotalConfigured) {
    modules.push({
      id: 'virustotal',
      label: 'VirusTotal Reputation',
      description: 'SHA-256 hash-only lookup (never uploads file bytes)',
    });
  }

  if (ext === 'pdf') {
    modules.push({
      id: 'pdf_analyzer',
      label: 'PDF Forensic Analyzer',
      description: 'Info/XMP metadata, incremental revisions, scripts, attachments & URIs',
    });
  } else if (ext === 'docx') {
    modules.push({
      id: 'docx_analyzer',
      label: 'DOCX Package Analyzer',
      description: 'ZIP/XML properties, tracked changes, comments, macros & external rels',
    });
  } else if (ext === 'jpg' || ext === 'jpeg' || ext === 'png') {
    modules.push({
      id: 'image_analyzer',
      label: 'Image Metadata Analyzer',
      description: 'JPEG EXIF tags & GPS, or PNG chunk inventory & text chunks',
    });
  }

  return modules;
}

export function isAssessmentMalwareDetected(assessment: Assessment): boolean {
  return assessment.malware_risk === 'detected' || assessment.overall_status === 'Known threat detected';
}
