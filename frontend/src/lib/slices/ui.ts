import { createSlice, type PayloadAction } from '@reduxjs/toolkit';

export const TIMEZONE_STORAGE_KEY = 'secra_timezone';

export const COMMON_TIMEZONES = [
  'UTC',
  'Asia/Taipei',
  'Asia/Tokyo',
  'America/New_York',
  'America/Los_Angeles',
  'Europe/Brussels',
  'Europe/London',
] as const;

export interface UiState {
  timezone: string;
  detectedTimezone: string;
  sidebarOpen: boolean;
  sidebarCollapsed: boolean;
}

const initialState: UiState = {
  timezone: 'UTC',
  detectedTimezone: 'UTC',
  sidebarOpen: false,
  sidebarCollapsed: false,
};

export function detectBrowserTimezone(): string {
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    return tz && tz.trim().length > 0 ? tz : 'UTC';
  } catch {
    return 'UTC';
  }
}

export function readPersistedTimezone(): string | null {
  if (typeof window === 'undefined') {
    return null;
  }
  try {
    const stored = window.localStorage.getItem(TIMEZONE_STORAGE_KEY);
    return stored && stored.trim().length > 0 ? stored : null;
  } catch {
    return null;
  }
}

function persistTimezone(timezone: string): void {
  if (typeof window === 'undefined') {
    return;
  }
  try {
    window.localStorage.setItem(TIMEZONE_STORAGE_KEY, timezone);
  } catch {
    // Ignore storage errors.
  }
}

const uiSlice = createSlice({
  name: 'ui',
  initialState,
  reducers: {
    hydrateTimezone(state, action: PayloadAction<{ userTimezone?: string } | undefined>) {
      const browserTz = detectBrowserTimezone();
      state.detectedTimezone = browserTz;
      const persisted = readPersistedTimezone();
      const userTz = action.payload?.userTimezone?.trim();
      state.timezone = persisted || userTz || browserTz || 'UTC';
    },
    setTimezone(state, action: PayloadAction<string>) {
      const next = action.payload.trim() || 'UTC';
      state.timezone = next;
      persistTimezone(next);
    },
    toggleSidebar(state) {
      state.sidebarOpen = !state.sidebarOpen;
    },
    setSidebarOpen(state, action: PayloadAction<boolean>) {
      state.sidebarOpen = action.payload;
    },
    toggleSidebarCollapsed(state) {
      state.sidebarCollapsed = !state.sidebarCollapsed;
    },
  },
});

export const {
  hydrateTimezone,
  setTimezone,
  toggleSidebar,
  setSidebarOpen,
  toggleSidebarCollapsed,
} = uiSlice.actions;

export default uiSlice.reducer;
