import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  Info,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type {
  FindingCategory,
  ModuleStatus,
  Severity,
} from '../types/forensics';
import {
  getCategoryLabel,
  getModuleStatusStyle,
  getSeverityStyle,
} from '../utils/forensics';

export const SeverityBadge: React.FC<{
  severity: Severity;
  category?: FindingCategory;
}> = ({ severity, category }) => {
  const cls = getSeverityStyle(severity, category);
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wider ${cls}`}
    >
      {category === 'malware' && severity !== 'info' ? (
        <ShieldAlert className="h-3 w-3" />
      ) : severity === 'medium' || severity === 'high' ? (
        <AlertTriangle className="h-3 w-3" />
      ) : (
        <Info className="h-3 w-3" />
      )}
      {severity}
    </span>
  );
};

export const CategoryPill: React.FC<{ category: FindingCategory | string }> = ({
  category,
}) => (
  <span className="inline-flex items-center rounded-md border border-[#D0D0CC] bg-[#F0EFEA] px-2 py-0.5 text-xs font-medium text-[#303030]">
    {getCategoryLabel(category)}
  </span>
);

export const ModuleStatusBadge: React.FC<{ status: ModuleStatus }> = ({
  status,
}) => {
  const cls = getModuleStatusStyle(status);
  const Icon =
    status === 'completed'
      ? CheckCircle2
      : status === 'partial'
      ? AlertTriangle
      : status === 'failed'
      ? XCircle
      : HelpCircle;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide ${cls}`}
    >
      <Icon className="h-3.5 w-3.5" />
      {status}
    </span>
  );
};

export const MalwareHeaderIcon: React.FC<{ detected: boolean }> = ({
  detected,
}) =>
  detected ? (
    <ShieldAlert className="h-6 w-6 text-[#B9414B]" />
  ) : (
    <ShieldCheck className="h-6 w-6 text-[#303030]" />
  );
