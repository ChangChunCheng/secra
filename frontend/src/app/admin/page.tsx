import { RoutePlaceholder } from '@/components/layout/RoutePlaceholder';

export default function AdminPage() {
  return (
    <RoutePlaceholder
      titleKey="views.admin.title"
      subtitleKey="views.admin.subtitle"
      routePath="/admin"
    />
  );
}
