import { createAsyncThunk, createSlice, type PayloadAction } from '@reduxjs/toolkit';
import {
  apiClient,
  ApiError,
  readStoredAuthToken,
  writeStoredAuthToken,
} from '@/lib/api/client';
import type { LoginRequest, User, UserTeamSummary } from '@/lib/gen/v2/auth';

export interface AuthState {
  token: string | null;
  user: User | null;
  isAuthenticated: boolean;
  initialized: boolean;
  loading: boolean;
  error: string | null;
  sessionExpired: boolean;
}

const initialState: AuthState = {
  token: null,
  user: null,
  isAuthenticated: false,
  initialized: false,
  loading: false,
  error: null,
  sessionExpired: false,
};

export interface AuthSessionPayload {
  token: string;
  user: User;
  teams: UserTeamSummary[];
}

export const loginThunk = createAsyncThunk<
  AuthSessionPayload,
  LoginRequest,
  { rejectValue: { message: string; status?: number } }
>('auth/login', async (credentials, { rejectWithValue }) => {
  try {
    const loginRes = await apiClient.auth.login(credentials);
    if (!loginRes.accessToken) {
      return rejectWithValue({ message: 'Missing access token in login response.' });
    }

    writeStoredAuthToken(loginRes.accessToken);

    try {
      const meRes = await apiClient.auth.getMe();
      const user = meRes.user ?? loginRes.user;
      if (!user) {
        writeStoredAuthToken(null);
        return rejectWithValue({ message: 'Missing user profile in response.' });
      }
      return {
        token: loginRes.accessToken,
        user,
        teams: meRes.teams ?? [],
      };
    } catch {
      if (loginRes.user) {
        return {
          token: loginRes.accessToken,
          user: loginRes.user,
          teams: [],
        };
      }
      writeStoredAuthToken(null);
      return rejectWithValue({ message: 'Failed to load user profile.' });
    }
  } catch (err) {
    writeStoredAuthToken(null);
    if (err instanceof ApiError) {
      return rejectWithValue({ message: err.message, status: err.status });
    }
    return rejectWithValue({
      message: err instanceof Error ? err.message : 'Authentication failed',
    });
  }
});

export const fetchMeThunk = createAsyncThunk<
  AuthSessionPayload | null,
  void,
  { rejectValue: { message: string; status?: number } }
>('auth/fetchMe', async (_, { rejectWithValue }) => {
  const token = readStoredAuthToken();
  if (!token) {
    return null;
  }

  try {
    const meRes = await apiClient.auth.getMe();
    if (!meRes.user) {
      writeStoredAuthToken(null);
      return null;
    }
    return {
      token,
      user: meRes.user,
      teams: meRes.teams ?? [],
    };
  } catch (err) {
    if (err instanceof ApiError && err.isUnauthorized) {
      writeStoredAuthToken(null);
      return rejectWithValue({ message: err.message, status: 401 });
    }
    if (err instanceof ApiError) {
      return rejectWithValue({ message: err.message, status: err.status });
    }
    return rejectWithValue({
      message: err instanceof Error ? err.message : 'Failed to verify session',
    });
  }
});

const authSlice = createSlice({
  name: 'auth',
  initialState,
  reducers: {
    setSession(
      state,
      action: PayloadAction<{ token: string; user: User }>,
    ) {
      writeStoredAuthToken(action.payload.token);
      state.token = action.payload.token;
      state.user = action.payload.user;
      state.isAuthenticated = true;
      state.initialized = true;
      state.error = null;
      state.sessionExpired = false;
    },
    logout(state, action: PayloadAction<{ expired?: boolean } | undefined>) {
      writeStoredAuthToken(null);
      state.token = null;
      state.user = null;
      state.isAuthenticated = false;
      state.initialized = true;
      state.loading = false;
      state.error = null;
      state.sessionExpired = Boolean(action.payload?.expired);
    },
    clearAuthError(state) {
      state.error = null;
      state.sessionExpired = false;
    },
  },
  extraReducers: (builder) => {
    builder
      .addCase(loginThunk.pending, (state) => {
        state.loading = true;
        state.error = null;
        state.sessionExpired = false;
      })
      .addCase(loginThunk.fulfilled, (state, action) => {
        state.loading = false;
        state.token = action.payload.token;
        state.user = action.payload.user;
        state.isAuthenticated = true;
        state.initialized = true;
        state.error = null;
        state.sessionExpired = false;
      })
      .addCase(loginThunk.rejected, (state, action) => {
        state.loading = false;
        state.token = null;
        state.user = null;
        state.isAuthenticated = false;
        state.initialized = true;
        state.error = action.payload?.message ?? 'Authentication failed';
      })
      .addCase(fetchMeThunk.pending, (state) => {
        state.loading = true;
      })
      .addCase(fetchMeThunk.fulfilled, (state, action) => {
        state.loading = false;
        state.initialized = true;
        if (action.payload) {
          state.token = action.payload.token;
          state.user = action.payload.user;
          state.isAuthenticated = true;
          state.sessionExpired = false;
        } else {
          state.token = null;
          state.user = null;
          state.isAuthenticated = false;
        }
      })
      .addCase(fetchMeThunk.rejected, (state, action) => {
        state.loading = false;
        state.initialized = true;
        if (action.payload?.status === 401) {
          state.token = null;
          state.user = null;
          state.isAuthenticated = false;
          state.sessionExpired = true;
        }
      });
  },
});

export const { setSession, logout, clearAuthError } = authSlice.actions;
export default authSlice.reducer;
