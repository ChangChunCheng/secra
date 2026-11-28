import { Suspense } from 'react';
import { AdvisoryExplorerView } from '@/components/intel/AdvisoryExplorerView';
import { LoadingPanel } from '@/components/intel/StatePanels';

export default function AdvisoriesPage() {
  return (
    <Suspense fallback={<LoadingPanel rows={8} />}>
      <AdvisoryExplorerView />
    </Suspense>
  );
}
