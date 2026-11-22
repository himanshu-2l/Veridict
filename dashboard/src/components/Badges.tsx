import React from 'react';
import clsx from 'clsx';
import type { Severity } from '../api';

export const SeverityBadge: React.FC<{ severity: Severity }> = ({ severity }) => {
  const styles: Record<Severity, { wrap: string; dot: string }> = {
    CRITICAL: {
      wrap: 'text-[#B91C1C] bg-[#FEF2F2] border-[#FECACA]',
      dot: 'bg-[#B91C1C]',
    },
    HIGH: {
      wrap: 'text-[#B45309] bg-[#FFFBEB] border-[#FDE68A]',
      dot: 'bg-[#B45309]',
    },
    MEDIUM: {
      wrap: 'text-[#1D4ED8] bg-[#EFF6FF] border-[#BFDBFE]',
      dot: 'bg-[#1D4ED8]',
    },
    LOW: {
      wrap: 'text-[#475569] bg-[#F8FAFC] border-[#E2E8F0]',
      dot: 'bg-[#475569]',
    },
  };

  const s = styles[severity];
  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[11px] font-mono font-semibold leading-none',
        s.wrap
      )}
    >
      <span className={clsx('w-1.5 h-1.5 rounded-full', s.dot)} />
      {severity}
    </span>
  );
};

export const GradeBadge: React.FC<{ grade: string }> = ({ grade }) => {
  const map: Record<string, string> = {
    A: 'text-[#047857] bg-[#ECFDF5] border-[#A7F3D0]',
    B: 'text-[#1D4ED8] bg-[#EFF6FF] border-[#BFDBFE]',
    C: 'text-[#B45309] bg-[#FFFBEB] border-[#FDE68A]',
    D: 'text-[#B91C1C] bg-[#FEF2F2] border-[#FECACA]',
    F: 'text-[#B91C1C] bg-[#FEF2F2] border-[#FECACA]',
  };
  return (
    <span
      className={clsx(
        'inline-flex items-center px-2 py-0.5 rounded border font-mono text-xs font-semibold tabular-nums',
        map[grade] || map.F
      )}
    >
      Grade {grade}
    </span>
  );
};

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const upper = status.toUpperCase();
  const isPass = upper === 'PASS' || upper === 'RESOLVED';
  const isFail = upper === 'FAIL' || upper === 'OPEN';
  return (
    <span
      className={clsx(
        'inline-flex items-center px-2 py-0.5 rounded border font-mono text-[11px] font-medium',
        isPass
          ? 'text-[#047857] bg-[#ECFDF5] border-[#A7F3D0]'
          : isFail
          ? 'text-[#B91C1C] bg-[#FEF2F2] border-[#FECACA]'
          : 'text-[#475569] bg-[#F8FAFC] border-[#E2E8F0]'
      )}
    >
      {upper}
    </span>
  );
};
