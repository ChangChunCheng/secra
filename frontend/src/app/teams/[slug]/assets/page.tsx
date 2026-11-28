import { TeamAssetsView } from '@/components/assets/TeamAssetsView';

export function generateStaticParams() {
  return [{ slug: 'default' }];
}

export default async function TeamAssetsPage({
  params,
}: {
  params: Promise<{ slug: string }>;
}) {
  const { slug } = await params;
  return <TeamAssetsView routeSlug={slug} />;
}
