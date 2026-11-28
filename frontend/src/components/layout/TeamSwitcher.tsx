'use client';

import { Users } from 'lucide-react';
import { usePathname, useRouter } from 'next/navigation';
import { useI18n } from '@/i18n';
import { TeamRole } from '@/lib/gen/v2/common';
import { selectTeam } from '@/lib/slices/team';
import { useAppDispatch, useAppSelector } from '@/lib/store';

export function TeamSwitcher() {
  const { t } = useI18n();
  const dispatch = useAppDispatch();
  const router = useRouter();
  const pathname = usePathname();
  const { teams, activeTeamId, activeTeamSlug } = useAppSelector((state) => state.team);

  if (teams.length === 0) {
    return (
      <div className="inline-flex items-center gap-1.5 rounded-md border border-slate-800 bg-slate-900/70 px-2.5 py-1.5 text-xs text-slate-500">
        <Users className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{t('team.noTeams')}</span>
      </div>
    );
  }

  const handleTeamChange = (nextTeamId: string) => {
    const selected = teams.find((team) => team.teamId === nextTeamId);
    if (!selected) {
      return;
    }
    dispatch(selectTeam(selected.teamId));

    if (pathname && pathname.startsWith('/teams/') && activeTeamSlug) {
      const updatedPath = pathname.replace(
        /^\/teams\/[^/]+/,
        `/teams/${encodeURIComponent(selected.teamSlug)}`,
      );
      if (updatedPath !== pathname) {
        router.push(updatedPath);
      }
    }
  };

  return (
    <div className="inline-flex items-center gap-1.5 rounded-md border border-slate-700/80 bg-slate-900/90 px-2.5 py-1.5 text-xs text-slate-200 transition-colors hover:border-slate-600">
      <Users className="h-3.5 w-3.5 shrink-0 text-sky-400" aria-hidden="true" />
      <label className="sr-only" htmlFor="secra-team-select">
        {t('team.label')}
      </label>
      <select
        id="secra-team-select"
        aria-label={t('team.switcherLabel')}
        value={activeTeamId ?? ''}
        onChange={(e) => handleTeamChange(e.target.value)}
        className="max-w-[180px] cursor-pointer truncate bg-transparent pr-1 font-medium text-slate-100 outline-none focus:text-cyan-300"
      >
        {teams.map((team) => {
          const roleSuffix =
            team.teamRole === TeamRole.TEAM_ROLE_LEAD
              ? ` (${t('nav.roleLead')})`
              : '';
          return (
            <option
              key={team.teamId}
              value={team.teamId}
              className="bg-slate-900 text-slate-100"
            >
              {team.teamName}
              {roleSuffix}
            </option>
          );
        })}
      </select>
    </div>
  );
}

export default TeamSwitcher;
