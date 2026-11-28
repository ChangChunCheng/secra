import { createSlice, type PayloadAction } from '@reduxjs/toolkit';
import type { UserTeamSummary } from '@/lib/gen/v2/auth';
import { fetchMeThunk, loginThunk, logout } from './auth';

export const ACTIVE_TEAM_STORAGE_KEY = 'secra_active_team_id';

export interface TeamState {
  teams: UserTeamSummary[];
  activeTeamId: string | null;
  activeTeamSlug: string | null;
  activeTeamName: string | null;
}

const initialState: TeamState = {
  teams: [],
  activeTeamId: null,
  activeTeamSlug: null,
  activeTeamName: null,
};

function readPersistedTeamId(): string | null {
  if (typeof window === 'undefined') {
    return null;
  }
  try {
    return window.localStorage.getItem(ACTIVE_TEAM_STORAGE_KEY);
  } catch {
    return null;
  }
}

function persistTeamId(teamId: string | null): void {
  if (typeof window === 'undefined') {
    return;
  }
  try {
    if (teamId) {
      window.localStorage.setItem(ACTIVE_TEAM_STORAGE_KEY, teamId);
    } else {
      window.localStorage.removeItem(ACTIVE_TEAM_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors.
  }
}

function applyTeams(state: TeamState, teams: UserTeamSummary[]): void {
  state.teams = teams;
  if (teams.length === 0) {
    state.activeTeamId = null;
    state.activeTeamSlug = null;
    state.activeTeamName = null;
    persistTeamId(null);
    return;
  }

  const preferredId = state.activeTeamId ?? readPersistedTeamId();
  const matched =
    teams.find((t) => t.teamId === preferredId || t.teamSlug === preferredId) ?? teams[0];

  state.activeTeamId = matched.teamId;
  state.activeTeamSlug = matched.teamSlug;
  state.activeTeamName = matched.teamName;
  persistTeamId(matched.teamId);
}

const teamSlice = createSlice({
  name: 'team',
  initialState,
  reducers: {
    setTeams(state, action: PayloadAction<UserTeamSummary[]>) {
      applyTeams(state, action.payload);
    },
    selectTeam(state, action: PayloadAction<string>) {
      const target = state.teams.find(
        (t) => t.teamId === action.payload || t.teamSlug === action.payload,
      );
      if (!target) {
        return;
      }
      state.activeTeamId = target.teamId;
      state.activeTeamSlug = target.teamSlug;
      state.activeTeamName = target.teamName;
      persistTeamId(target.teamId);
    },
    clearTeams(state) {
      state.teams = [];
      state.activeTeamId = null;
      state.activeTeamSlug = null;
      state.activeTeamName = null;
      persistTeamId(null);
    },
  },
  extraReducers: (builder) => {
    builder
      .addCase(loginThunk.fulfilled, (state, action) => {
        applyTeams(state, action.payload.teams);
      })
      .addCase(fetchMeThunk.fulfilled, (state, action) => {
        if (action.payload) {
          applyTeams(state, action.payload.teams);
        } else {
          state.teams = [];
          state.activeTeamId = null;
          state.activeTeamSlug = null;
          state.activeTeamName = null;
        }
      })
      .addCase(logout, (state) => {
        state.teams = [];
        state.activeTeamId = null;
        state.activeTeamSlug = null;
        state.activeTeamName = null;
        persistTeamId(null);
      });
  },
});

export const { setTeams, selectTeam, clearTeams } = teamSlice.actions;
export default teamSlice.reducer;
