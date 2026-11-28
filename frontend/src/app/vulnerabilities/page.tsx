import { Suspense } from 'react';
import { LoadingPanel } from '@/components/intel/StatePanels';
import { VulnerabilityExplorerView } from '@/components/intel/VulnerabilityExplorerView';

export default function VulnerabilitiesPage() {
  return (
    <Suspense fallback={<LoadingPanel rows={8} />}>
      <VulnerabilityExplorerView />
    </Suspense>
  );
}
