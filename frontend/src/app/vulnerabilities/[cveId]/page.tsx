import { Suspense } from 'react';
import { CveDossierView } from '@/components/intel/CveDossierView';
import { LoadingPanel } from '@/components/intel/StatePanels';

export function generateStaticParams() {
  return [{ cveId: 'CVE-2026-0001' }];
}

export default async function VulnerabilityDossierPage({
  params,
}: {
  params: Promise<{ cveId: string }>;
}) {
  const { cveId } = await params;

  return (
    <Suspense fallback={<LoadingPanel rows={8} />}>
      <CveDossierView initialCveId={cveId} />
    </Suspense>
  );
}
