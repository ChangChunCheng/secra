import { Suspense } from 'react';
import { AdvisoryDetailPageView } from '@/components/intel/AdvisoryDetailPageView';
import { LoadingPanel } from '@/components/intel/StatePanels';

export default function AdvisoryDetailPage() {
  return (
    <Suspense fallback={<LoadingPanel rows={6} />}>
      <AdvisoryDetailPageView />
    </Suspense>
  );
}
