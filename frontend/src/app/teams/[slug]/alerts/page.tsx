import { TeamAlertsView } from '@/components/alerts/TeamAlertsView';

export function generateStaticParams() {
  return [{ slug: 'default' }];
}

export default async function TeamAlertsPage({
  params,
}: {
  params: Promise<{ slug: string }>;
}) {
  const { slug } = await params;
  return <TeamAlertsView routeSlug={slug} />;
}
