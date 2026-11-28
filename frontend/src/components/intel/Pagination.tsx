'use client';

import { ChevronLeft, ChevronRight } from 'lucide-react';
import { useI18n } from '@/i18n';
import type { PageResponse } from '@/lib/gen/v2/common';
import { formatCount, parseCount } from './format';

export interface PaginationProps {
  page: number;
  pageInfo?: PageResponse;
  onPageChange: (nextPage: number) => void;
  disabled?: boolean;
}

export function Pagination({
  page,
  pageInfo,
  onPageChange,
  disabled = false,
}: PaginationProps) {
  const { t, locale } = useI18n();
  const totalCount = parseCount(pageInfo?.totalCount);
  const totalPages = Math.max(1, pageInfo?.totalPages ?? 1);
  const currentPage = Math.max(1, pageInfo?.page || page);

  const canPrev = !disabled && currentPage > 1;
  const canNext = !disabled && currentPage < totalPages;

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 px-4 py-3 text-xs text-slate-400">
      <div className="flex items-center gap-3">
        <span>
          {t('common.paginationTotal', {
            total: formatCount(totalCount, locale),
          })}
        </span>
        <span className="text-slate-600">•</span>
        <span>
          {t('common.paginationPageOf', {
            page: currentPage,
            totalPages,
          })}
        </span>
      </div>

      <div className="flex items-center gap-1.5">
        <button
          type="button"
          disabled={!canPrev}
          onClick={() => onPageChange(currentPage - 1)}
          className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{t('common.paginationPrevious')}</span>
        </button>
        <button
          type="button"
          disabled={!canNext}
          onClick={() => onPageChange(currentPage + 1)}
          className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <span>{t('common.paginationNext')}</span>
          <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}

export default Pagination;
