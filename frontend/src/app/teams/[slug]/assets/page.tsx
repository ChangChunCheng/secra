import { RoutePlaceholder } from '@/components/layout/RoutePlaceholder';

export function generateStaticParams() {
  return [{ slug: 'default' }];
}

export default async function TeamAssetsPage({
  params,
}: {
  params: Promise<{ slug: string }>;
}) {
  const { slug } = await params;

  return (
    <RoutePlaceholder
      titleKey="views.teamAssets.title"
      subtitleKey="views.teamAssets.subtitle"
      routePath={`/teams/${slug}/assets`}
      teamSlug={slug}
    />
  );
}
