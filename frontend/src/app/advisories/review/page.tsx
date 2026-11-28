import { RoutePlaceholder } from '@/components/layout/RoutePlaceholder';

export default function ReviewQueuePage() {
  return (
    <RoutePlaceholder
      titleKey="views.reviewQueue.title"
      subtitleKey="views.reviewQueue.subtitle"
      routePath="/advisories/review"
    />
  );
}
