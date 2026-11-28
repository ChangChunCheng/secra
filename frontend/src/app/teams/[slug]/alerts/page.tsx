import { RoutePlaceholder } from '@/components/layout/RoutePlaceholder';

export function generateStaticParams() {
  return [{ slug: 'default' }];
}

export default async function TeamAlertsPage({
  params,
}: {
  params: Promise<{ slug: string }>;
}) {
  const { slug } = await params;

  return (
    <RoutePlaceholder
      titleKey="views.teamAlerts.title"
      subtitleKey="views.teamAlerts.subtitle"
      routePath={`/teams/${slug}/alerts`}
      teamSlug={slug}
    />
  );
}
