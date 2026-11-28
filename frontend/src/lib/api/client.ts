import type {
  Advisory,
  GetAdvisoryResponse,
  ListAdvisoriesRequest,
  ListAdvisoriesResponse,
  ListReviewQueueRequest,
  ListReviewQueueResponse,
  ReviewAdvisoryRequest,
  ReviewAdvisoryResponse,
  SubmitAdvisoryRequest,
  SubmitAdvisoryResponse,
} from '@/lib/gen/v2/advisory';
import type {
  AlertDelivery,
  AlertRule,
  CreateAlertRuleRequest,
  CreateAlertRuleResponse,
  CreateNotificationChannelRequest,
  CreateNotificationChannelResponse,
  DeleteAlertRuleResponse,
  DeleteNotificationChannelResponse,
  ListAlertDeliveriesRequest,
  ListAlertDeliveriesResponse,
  ListAlertRulesRequest,
  ListAlertRulesResponse,
  ListNotificationChannelsRequest,
  ListNotificationChannelsResponse,
  NotificationChannel,
  TestNotificationChannelRequest,
  TestNotificationChannelResponse,
  UpdateAlertRuleRequest,
  UpdateAlertRuleResponse,
  UpdateNotificationChannelRequest,
  UpdateNotificationChannelResponse,
} from '@/lib/gen/v2/alert';
import type {
  Asset,
  CheckExposureRequest,
  CheckExposureResponse,
  CreateAssetRequest,
  CreateAssetResponse,
  DeleteAssetResponse,
  Exposure,
  GetAssetResponse,
  ImportAssetsRequest,
  ImportAssetsResponse,
  ListAssetsRequest,
  ListAssetsResponse,
  ListExposuresRequest,
  ListExposuresResponse,
  UpdateAssetRequest,
  UpdateAssetResponse,
} from '@/lib/gen/v2/asset';
import type {
  APIToken,
  AuditLog,
  CreateAPITokenRequest,
  CreateAPITokenResponse,
  CreateUserRequest,
  CreateUserResponse,
  DeleteUserResponse,
  GetMeResponse,
  ListAPITokensRequest,
  ListAPITokensResponse,
  ListAuditLogsRequest,
  ListAuditLogsResponse,
  ListUsersRequest,
  ListUsersResponse,
  LoginRequest,
  LoginResponse,
  RevokeAPITokenResponse,
  UpdateUserRequest,
  UpdateUserResponse,
  User,
} from '@/lib/gen/v2/auth';
import type { PageRequest } from '@/lib/gen/v2/common';
import type {
  CollectorRun,
  CreateSourceRequest,
  CreateSourceResponse,
  DeleteSourceResponse,
  GetSourceResponse,
  ListCollectorRunsRequest,
  ListCollectorRunsResponse,
  ListSourcesRequest,
  ListSourcesResponse,
  Source,
  TriggerCollectorRequest,
  TriggerCollectorResponse,
  UpdateSourceRequest,
  UpdateSourceResponse,
} from '@/lib/gen/v2/source';
import type {
  AddTeamMemberRequest,
  AddTeamMemberResponse,
  CreateTeamRequest,
  CreateTeamResponse,
  DeleteTeamResponse,
  GetTeamResponse,
  ListTeamMembersRequest,
  ListTeamMembersResponse,
  ListTeamsRequest,
  ListTeamsResponse,
  RemoveTeamMemberResponse,
  Team,
  TeamMember,
  UpdateTeamMemberRoleRequest,
  UpdateTeamMemberRoleResponse,
  UpdateTeamRequest,
  UpdateTeamResponse,
} from '@/lib/gen/v2/team';
import type {
  AddTriageNoteRequest,
  AddTriageNoteResponse,
  CVEDossier,
  DashboardStats,
  GetCVEDossierResponse,
  GetDashboardStatsRequest,
  GetDashboardStatsResponse,
  GetVulnerabilityResponse,
  ListTriageNotesRequest,
  ListTriageNotesResponse,
  SearchVulnerabilitiesRequest,
  SearchVulnerabilitiesResponse,
  TriageNote,
  TriageRecord,
  UpdateTriageStatusRequest,
  UpdateTriageStatusResponse,
  Vulnerability,
} from '@/lib/gen/v2/vulnerability';

export const DEFAULT_API_BASE_URL = '/api/v2';
export const AUTH_TOKEN_STORAGE_KEY = 'secra_access_token';

interface GrpcGatewayErrorPayload {
  code?: number;
  message?: string;
  error?: string;
  details?: unknown[];
}

export class ApiError extends Error {
  public readonly status: number;
  public readonly code?: number;
  public readonly details?: unknown;
  public readonly rawBody?: unknown;

  constructor(
    message: string,
    status: number,
    options?: { code?: number; details?: unknown; rawBody?: unknown },
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = options?.code;
    this.details = options?.details;
    this.rawBody = options?.rawBody;
  }

  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }

  get isNotFound(): boolean {
    return this.status === 404;
  }
}

export function readStoredAuthToken(): string | null {
  if (typeof window === 'undefined') {
    return null;
  }
  try {
    return window.localStorage.getItem(AUTH_TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function writeStoredAuthToken(token: string | null): void {
  if (typeof window === 'undefined') {
    return;
  }
  try {
    if (token) {
      window.localStorage.setItem(AUTH_TOKEN_STORAGE_KEY, token);
    } else {
      window.localStorage.removeItem(AUTH_TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors in restricted contexts.
  }
}

type UnauthorizedHandler = () => void;
const unauthorizedHandlers = new Set<UnauthorizedHandler>();

export function registerUnauthorizedHandler(handler: UnauthorizedHandler): () => void {
  unauthorizedHandlers.add(handler);
  return () => {
    unauthorizedHandlers.delete(handler);
  };
}

function notifyUnauthorizedHandlers(): void {
  for (const handler of unauthorizedHandlers) {
    try {
      handler();
    } catch {
      // Keep client resilient if a subscriber throws.
    }
  }
}

type QueryPrimitive = string | number | boolean | undefined | null;
type QueryValue = QueryPrimitive | readonly QueryPrimitive[];

function appendPageParams(params: URLSearchParams, page?: Partial<PageRequest>): void {
  if (!page) {
    return;
  }
  if (page.page !== undefined && page.page > 0) {
    params.set('page.page', String(page.page));
  }
  if (page.pageSize !== undefined && page.pageSize > 0) {
    params.set('page.pageSize', String(page.pageSize));
  }
  if (page.pageToken) {
    params.set('page.pageToken', page.pageToken);
  }
}

function buildQueryString(
  query: Record<string, QueryValue>,
  page?: Partial<PageRequest>,
): string {
  const params = new URLSearchParams();

  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === '') {
      continue;
    }
    if (Array.isArray(value)) {
      for (const item of value) {
        if (item !== undefined && item !== null && item !== '') {
          params.append(key, String(item));
        }
      }
    } else {
      params.set(key, String(value));
    }
  }

  appendPageParams(params, page);

  const serialized = params.toString();
  return serialized ? `?${serialized}` : '';
}

function encodeSegment(value: string): string {
  return encodeURIComponent(value);
}

function uint8ArrayToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export interface ApiClientOptions {
  baseUrl?: string;
  getToken?: () => string | null;
  onUnauthorized?: () => void;
  fetchImpl?: typeof fetch;
}

export type PartialPage<T> = Omit<Partial<T>, 'page'> & {
  page?: Partial<PageRequest>;
};

export interface ImportAssetsInput
  extends Omit<Partial<ImportAssetsRequest>, 'teamId' | 'payload'> {
  teamId: string;
  format: string;
  payload?: Uint8Array | string;
  payloadText?: string;
  replaceExisting?: boolean;
}

export interface RequestOptions {
  signal?: AbortSignal;
  skipAuth?: boolean;
}

export function createApiClient(options: ApiClientOptions = {}) {
  const baseUrl = (
    options.baseUrl ??
    process.env.NEXT_PUBLIC_API_URL ??
    DEFAULT_API_BASE_URL
  ).replace(/\/+$/, '');

  const getToken = options.getToken ?? readStoredAuthToken;
  const onUnauthorized =
    options.onUnauthorized ??
    (() => {
      writeStoredAuthToken(null);
      notifyUnauthorizedHandlers();
    });

  async function request<TResponse>(
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
    path: string,
    body?: unknown,
    reqOptions?: RequestOptions,
  ): Promise<TResponse> {
    const fetchFn = options.fetchImpl ?? globalThis.fetch;
    const headers: Record<string, string> = {
      Accept: 'application/json',
    };

    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    if (!reqOptions?.skipAuth) {
      const token = getToken();
      if (token) {
        headers.Authorization = `Bearer ${token}`;
      }
    }

    const response = await fetchFn(`${baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: reqOptions?.signal,
    });

    const contentType = response.headers.get('content-type') ?? '';
    let parsedBody: unknown = undefined;

    if (response.status !== 204) {
      if (contentType.includes('application/json')) {
        try {
          parsedBody = await response.json();
        } catch {
          parsedBody = undefined;
        }
      } else {
        const text = await response.text();
        parsedBody = text || undefined;
      }
    }

    if (!response.ok) {
      if (response.status === 401 && !reqOptions?.skipAuth) {
        onUnauthorized();
      }

      const gatewayErr =
        parsedBody && typeof parsedBody === 'object'
          ? (parsedBody as GrpcGatewayErrorPayload)
          : undefined;

      const message =
        gatewayErr?.message ||
        gatewayErr?.error ||
        (typeof parsedBody === 'string' && parsedBody.trim()) ||
        response.statusText ||
        `HTTP ${response.status}`;

      throw new ApiError(message, response.status, {
        code: gatewayErr?.code,
        details: gatewayErr?.details,
        rawBody: parsedBody,
      });
    }

    return parsedBody as TResponse;
  }

  return {
    baseUrl,

    auth: {
      login(payload: LoginRequest, reqOptions?: RequestOptions): Promise<LoginResponse> {
        return request<LoginResponse>('POST', '/auth/login', payload, {
          ...reqOptions,
          skipAuth: true,
        });
      },

      getMe(reqOptions?: RequestOptions): Promise<GetMeResponse> {
        return request<GetMeResponse>('GET', '/auth/me', undefined, reqOptions);
      },

      createUser(
        payload: Partial<CreateUserRequest> &
          Pick<CreateUserRequest, 'username' | 'email' | 'password' | 'orgRole'>,
        reqOptions?: RequestOptions,
      ): Promise<CreateUserResponse> {
        return request<CreateUserResponse>('POST', '/users', payload, reqOptions);
      },

      listUsers(
        params: PartialPage<ListUsersRequest> = {},
        reqOptions?: RequestOptions,
      ): Promise<ListUsersResponse> {
        const qs = buildQueryString(
          {
            query: params.query,
            orgRole: params.orgRole,
            includeDisabled: params.includeDisabled,
          },
          params.page,
        );
        return request<ListUsersResponse>('GET', `/users${qs}`, undefined, reqOptions);
      },

      updateUser(
        payload: UpdateUserRequest,
        reqOptions?: RequestOptions,
      ): Promise<UpdateUserResponse> {
        const { id, ...body } = payload;
        return request<UpdateUserResponse>(
          'PATCH',
          `/users/${encodeSegment(id)}`,
          body,
          reqOptions,
        );
      },

      deleteUser(id: string, reqOptions?: RequestOptions): Promise<DeleteUserResponse> {
        return request<DeleteUserResponse>(
          'DELETE',
          `/users/${encodeSegment(id)}`,
          undefined,
          reqOptions,
        );
      },

      createAPIToken(
        payload: Partial<CreateAPITokenRequest> &
          Pick<CreateAPITokenRequest, 'name' | 'scopes'>,
        reqOptions?: RequestOptions,
      ): Promise<CreateAPITokenResponse> {
        return request<CreateAPITokenResponse>('POST', '/tokens', payload, reqOptions);
      },

      listAPITokens(
        params: PartialPage<ListAPITokensRequest> = {},
        reqOptions?: RequestOptions,
      ): Promise<ListAPITokensResponse> {
        const qs = buildQueryString(
          {
            userId: params.userId,
            teamId: params.teamId,
            includeRevoked: params.includeRevoked,
          },
          params.page,
        );
        return request<ListAPITokensResponse>('GET', `/tokens${qs}`, undefined, reqOptions);
      },

      revokeAPIToken(
        id: string,
        reqOptions?: RequestOptions,
      ): Promise<RevokeAPITokenResponse> {
        return request<RevokeAPITokenResponse>(
          'DELETE',
          `/tokens/${encodeSegment(id)}`,
          undefined,
          reqOptions,
        );
      },

      listAuditLogs(
        params: PartialPage<ListAuditLogsRequest> = {},
        reqOptions?: RequestOptions,
      ): Promise<ListAuditLogsResponse> {
        const qs = buildQueryString(
          {
            actorId: params.actorId,
            action: params.action,
            resourceType: params.resourceType,
            resourceId: params.resourceId,
            since: params.since,
            until: params.until,
          },
          params.page,
        );
        return request<ListAuditLogsResponse>(
          'GET',
          `/audit-logs${qs}`,
          undefined,
          reqOptions,
        );
      },
    },

    teams: {
      list(
        params: PartialPage<ListTeamsRequest> = {},
        reqOptions?: RequestOptions,
      ): Promise<ListTeamsResponse> {
        const qs = buildQueryString(
          {
            query: params.query,
            onlyMine: params.onlyMine,
          },
          params.page,
        );
        return request<ListTeamsResponse>('GET', `/teams${qs}`, undefined, reqOptions);
      },

      get(id: string, reqOptions?: RequestOptions): Promise<GetTeamResponse> {
        return request<GetTeamResponse>(
          'GET',
          `/teams/${encodeSegment(id)}`,
          undefined,
          reqOptions,
        );
      },

      create(
        payload: Partial<CreateTeamRequest> & Pick<CreateTeamRequest, 'slug' | 'name'>,
        reqOptions?: RequestOptions,
      ): Promise<CreateTeamResponse> {
        return request<CreateTeamResponse>('POST', '/teams', payload, reqOptions);
      },

      update(
        payload: UpdateTeamRequest,
        reqOptions?: RequestOptions,
      ): Promise<UpdateTeamResponse> {
        const { id, ...body } = payload;
        return request<UpdateTeamResponse>(
          'PATCH',
          `/teams/${encodeSegment(id)}`,
          body,
          reqOptions,
        );
      },

      delete(id: string, reqOptions?: RequestOptions): Promise<DeleteTeamResponse> {
        return request<DeleteTeamResponse>(
          'DELETE',
          `/teams/${encodeSegment(id)}`,
          undefined,
          reqOptions,
        );
      },

      listMembers(
        params: { teamId: string; page?: Partial<PageRequest> } & Partial<
          Omit<ListTeamMembersRequest, 'teamId' | 'page'>
        >,
        reqOptions?: RequestOptions,
      ): Promise<ListTeamMembersResponse> {
        const qs = buildQueryString({}, params.page);
        return request<ListTeamMembersResponse>(
          'GET',
          `/teams/${encodeSegment(params.teamId)}/members${qs}`,
          undefined,
          reqOptions,
        );
      },

      addMember(
        payload: AddTeamMemberRequest,
        reqOptions?: RequestOptions,
      ): Promise<AddTeamMemberResponse> {
        const { teamId, ...body } = payload;
        return request<AddTeamMemberResponse>(
          'POST',
          `/teams/${encodeSegment(teamId)}/members`,
          body,
          reqOptions,
        );
      },

      updateMemberRole(
        payload: UpdateTeamMemberRoleRequest,
        reqOptions?: RequestOptions,
      ): Promise<UpdateTeamMemberRoleResponse> {
        const { teamId, userId, ...body } = payload;
        return request<UpdateTeamMemberRoleResponse>(
          'PATCH',
          `/teams/${encodeSegment(teamId)}/members/${encodeSegment(userId)}`,
          body,
          reqOptions,
        );
      },

      removeMember(
        teamId: string,
        userId: string,
        reqOptions?: RequestOptions,
      ): Promise<RemoveTeamMemberResponse> {
        return request<RemoveTeamMemberResponse>(
          'DELETE',
          `/teams/${encodeSegment(teamId)}/members/${encodeSegment(userId)}`,
          undefined,
          reqOptions,
        );
      },
    },

    sources: {
      list(
        params: PartialPage<ListSourcesRequest> = {},
        reqOptions?: RequestOptions,
      ): Promise<ListSourcesResponse> {
        const qs = buildQueryString(
          {
            region: params.region,
            category: params.category,
            enabled: params.enabled,
          },
          params.page,
        );
        return request<ListSourcesResponse>('GET', `/sources${qs}`, undefined, reqOptions);
      },

      get(id: string, reqOptions?: RequestOptions): Promise<GetSourceResponse> {
        return request<GetSourceResponse>(
          'GET',
          `/sources/${encodeSegment(id)}`,
          undefined,
          reqOptions,
        );
      },

      create(
        payload: Partial<CreateSourceRequest> &
          Pick<CreateSourceRequest, 'slug' | 'name' | 'protocol'>,
        reqOptions?: RequestOptions,
      ): Promise<CreateSourceResponse> {
        return request<CreateSourceResponse>('POST', '/sources', payload, reqOptions);
      },

      update(
        payload: Partial<UpdateSourceRequest> & Pick<UpdateSourceRequest, 'id'>,
        reqOptions?: RequestOptions,
      ): Promise<UpdateSourceResponse> {
        const { id, ...body } = payload;
        return request<UpdateSourceResponse>(
          'PATCH',
          `/sources/${encodeSegment(id)}`,
          body,
          reqOptions,
        );
      },

      delete(id: string, reqOptions?: RequestOptions): Promise<DeleteSourceResponse> {
        return request<DeleteSourceResponse>(
          'DELETE',
          `/sources/${encodeSegment(id)}`,
          undefined,
          reqOptions,
        );
      },

      trigger(
        payload: Partial<TriggerCollectorRequest> & Pick<TriggerCollectorRequest, 'id'>,
        reqOptions?: RequestOptions,
      ): Promise<TriggerCollectorResponse> {
        const { id, ...body } = payload;
        return request<TriggerCollectorResponse>(
          'POST',
          `/sources/${encodeSegment(id)}/trigger`,
          body,
          reqOptions,
        );
      },

      listRuns(
        params: { sourceId: string; page?: Partial<PageRequest> } & Partial<
          Omit<ListCollectorRunsRequest, 'sourceId' | 'page'>
        >,
        reqOptions?: RequestOptions,
      ): Promise<ListCollectorRunsResponse> {
        const qs = buildQueryString({ status: params.status }, params.page);
        return request<ListCollectorRunsResponse>(
          'GET',
          `/sources/${encodeSegment(params.sourceId)}/runs${qs}`,
          undefined,
          reqOptions,
        );
      },

      listAllRuns(
        params: PartialPage<ListCollectorRunsRequest> = {},
        reqOptions?: RequestOptions,
      ): Promise<ListCollectorRunsResponse> {
        const qs = buildQueryString(
          {
            sourceId: params.sourceId,
            status: params.status,
          },
          params.page,
        );
        return request<ListCollectorRunsResponse>(
          'GET',
          `/collector-runs${qs}`,
          undefined,
          reqOptions,
        );
      },
    },

    advisories: {
      list(
        params: PartialPage<ListAdvisoriesRequest> = {},
        reqOptions?: RequestOptions,
      ): Promise<ListAdvisoriesResponse> {
        const qs = buildQueryString(
          {
            query: params.query,
            region: params.region,
            sourceSlug: params.sourceSlug,
            severity: params.severity,
            reviewStatus: params.reviewStatus,
            hasCve: params.hasCve,
            publishedAfter: params.publishedAfter,
            publishedBefore: params.publishedBefore,
          },
          params.page,
        );
        return request<ListAdvisoriesResponse>(
          'GET',
          `/advisories${qs}`,
          undefined,
          reqOptions,
        );
      },

      get(id: string, reqOptions?: RequestOptions): Promise<GetAdvisoryResponse> {
        return request<GetAdvisoryResponse>(
          'GET',
          `/advisories/${encodeSegment(id)}`,
          undefined,
          reqOptions,
        );
      },

      submit(
        payload: Partial<SubmitAdvisoryRequest> & Pick<SubmitAdvisoryRequest, 'title'>,
        reqOptions?: RequestOptions,
      ): Promise<SubmitAdvisoryResponse> {
        return request<SubmitAdvisoryResponse>(
          'POST',
          '/advisories',
          payload,
          reqOptions,
        );
      },

      review(
        payload: ReviewAdvisoryRequest,
        reqOptions?: RequestOptions,
      ): Promise<ReviewAdvisoryResponse> {
        const { id, ...body } = payload;
        return request<ReviewAdvisoryResponse>(
          'POST',
          `/advisories/${encodeSegment(id)}/review`,
          body,
          reqOptions,
        );
      },

      listReviewQueue(
        params: PartialPage<ListReviewQueueRequest> = {},
        reqOptions?: RequestOptions,
      ): Promise<ListReviewQueueResponse> {
        const qs = buildQueryString(
          {
            region: params.region,
            severity: params.severity,
          },
          params.page,
        );
        return request<ListReviewQueueResponse>(
          'GET',
          `/advisories/review-queue${qs}`,
          undefined,
          reqOptions,
        );
      },
    },

    vulnerabilities: {
      search(
        params: PartialPage<SearchVulnerabilitiesRequest> = {},
        reqOptions?: RequestOptions,
      ): Promise<SearchVulnerabilitiesResponse> {
        const qs = buildQueryString(
          {
            query: params.query,
            severities: params.severities,
            isKev: params.isKev,
            regions: params.regions,
            sourceSlugs: params.sourceSlugs,
            vendor: params.vendor,
            product: params.product,
            publishedAfter: params.publishedAfter,
            publishedBefore: params.publishedBefore,
            teamId: params.teamId,
            onlyExposed: params.onlyExposed,
          },
          params.page,
        );
        return request<SearchVulnerabilitiesResponse>(
          'GET',
          `/vulnerabilities${qs}`,
          undefined,
          reqOptions,
        );
      },

      get(
        cveId: string,
        teamId?: string,
        reqOptions?: RequestOptions,
      ): Promise<GetVulnerabilityResponse> {
        const qs = buildQueryString({ teamId });
        return request<GetVulnerabilityResponse>(
          'GET',
          `/vulnerabilities/${encodeSegment(cveId)}${qs}`,
          undefined,
          reqOptions,
        );
      },

      getDossier(
        cveId: string,
        teamId?: string,
        reqOptions?: RequestOptions,
      ): Promise<GetCVEDossierResponse> {
        const qs = buildQueryString({ teamId });
        return request<GetCVEDossierResponse>(
          'GET',
          `/vulnerabilities/${encodeSegment(cveId)}/dossier${qs}`,
          undefined,
          reqOptions,
        );
      },

      updateTriageStatus(
        payload: Partial<UpdateTriageStatusRequest> &
          Pick<UpdateTriageStatusRequest, 'teamId' | 'status'>,
        reqOptions?: RequestOptions,
      ): Promise<UpdateTriageStatusResponse> {
        return request<UpdateTriageStatusResponse>(
          'PUT',
          '/triage',
          payload,
          reqOptions,
        );
      },

      addTriageNote(
        payload: Partial<AddTriageNoteRequest> &
          Pick<AddTriageNoteRequest, 'teamId' | 'bodyMarkdown'>,
        reqOptions?: RequestOptions,
      ): Promise<AddTriageNoteResponse> {
        return request<AddTriageNoteResponse>(
          'POST',
          '/triage/notes',
          payload,
          reqOptions,
        );
      },

      listTriageNotes(
        params: PartialPage<ListTriageNotesRequest> = {},
        reqOptions?: RequestOptions,
      ): Promise<ListTriageNotesResponse> {
        const qs = buildQueryString(
          {
            teamId: params.teamId,
            vulnerabilityId: params.vulnerabilityId,
            advisoryId: params.advisoryId,
          },
          params.page,
        );
        return request<ListTriageNotesResponse>(
          'GET',
          `/triage/notes${qs}`,
          undefined,
          reqOptions,
        );
      },

      getDashboardStats(
        params: Partial<GetDashboardStatsRequest> = {},
        reqOptions?: RequestOptions,
      ): Promise<GetDashboardStatsResponse> {
        const qs = buildQueryString({
          teamId: params.teamId,
          recentLimit: params.recentLimit,
        });
        return request<GetDashboardStatsResponse>(
          'GET',
          `/dashboard/stats${qs}`,
          undefined,
          reqOptions,
        );
      },
    },

    assets: {
      list(
        params: { teamId: string; page?: Partial<PageRequest> } & Partial<
          Omit<ListAssetsRequest, 'teamId' | 'page'>
        >,
        reqOptions?: RequestOptions,
      ): Promise<ListAssetsResponse> {
        const qs = buildQueryString(
          {
            query: params.query,
            assetType: params.assetType,
            vendorNorm: params.vendorNorm,
            productNorm: params.productNorm,
          },
          params.page,
        );
        return request<ListAssetsResponse>(
          'GET',
          `/teams/${encodeSegment(params.teamId)}/assets${qs}`,
          undefined,
          reqOptions,
        );
      },

      get(
        teamId: string,
        id: string,
        reqOptions?: RequestOptions,
      ): Promise<GetAssetResponse> {
        return request<GetAssetResponse>(
          'GET',
          `/teams/${encodeSegment(teamId)}/assets/${encodeSegment(id)}`,
          undefined,
          reqOptions,
        );
      },

      create(
        payload: Partial<CreateAssetRequest> & Pick<CreateAssetRequest, 'teamId' | 'name'>,
        reqOptions?: RequestOptions,
      ): Promise<CreateAssetResponse> {
        const { teamId, ...body } = payload;
        return request<CreateAssetResponse>(
          'POST',
          `/teams/${encodeSegment(teamId)}/assets`,
          body,
          reqOptions,
        );
      },

      update(
        payload: Partial<UpdateAssetRequest> & Pick<UpdateAssetRequest, 'teamId' | 'id'>,
        reqOptions?: RequestOptions,
      ): Promise<UpdateAssetResponse> {
        const { teamId, id, ...body } = payload;
        return request<UpdateAssetResponse>(
          'PATCH',
          `/teams/${encodeSegment(teamId)}/assets/${encodeSegment(id)}`,
          body,
          reqOptions,
        );
      },

      delete(
        teamId: string,
        id: string,
        reqOptions?: RequestOptions,
      ): Promise<DeleteAssetResponse> {
        return request<DeleteAssetResponse>(
          'DELETE',
          `/teams/${encodeSegment(teamId)}/assets/${encodeSegment(id)}`,
          undefined,
          reqOptions,
        );
      },

      import(
        payload: ImportAssetsInput,
        reqOptions?: RequestOptions,
      ): Promise<ImportAssetsResponse> {
        const { teamId, payload: rawPayload, ...rest } = payload;
        const body = {
          ...rest,
          ...(rawPayload !== undefined
            ? {
                payload:
                  rawPayload instanceof Uint8Array
                    ? uint8ArrayToBase64(rawPayload)
                    : rawPayload,
              }
            : {}),
        };
        return request<ImportAssetsResponse>(
          'POST',
          `/teams/${encodeSegment(teamId)}/assets/import`,
          body,
          reqOptions,
        );
      },

      listExposures(
        params: { teamId: string; page?: Partial<PageRequest> } & Partial<
          Omit<ListExposuresRequest, 'teamId' | 'page'>
        >,
        reqOptions?: RequestOptions,
      ): Promise<ListExposuresResponse> {
        const qs = buildQueryString(
          {
            assetId: params.assetId,
            matchConfidence: params.matchConfidence,
            severity: params.severity,
            triageStatus: params.triageStatus,
            isKev: params.isKev,
          },
          params.page,
        );
        return request<ListExposuresResponse>(
          'GET',
          `/teams/${encodeSegment(params.teamId)}/exposures${qs}`,
          undefined,
          reqOptions,
        );
      },

      checkExposure(
        payload: Partial<CheckExposureRequest>,
        reqOptions?: RequestOptions,
      ): Promise<CheckExposureResponse> {
        return request<CheckExposureResponse>(
          'POST',
          '/exposures/check',
          payload,
          reqOptions,
        );
      },
    },

    alerts: {
      listChannels(
        params: { teamId: string; page?: Partial<PageRequest> } & Partial<
          Omit<ListNotificationChannelsRequest, 'teamId' | 'page'>
        >,
        reqOptions?: RequestOptions,
      ): Promise<ListNotificationChannelsResponse> {
        const qs = buildQueryString({ channelType: params.channelType }, params.page);
        return request<ListNotificationChannelsResponse>(
          'GET',
          `/teams/${encodeSegment(params.teamId)}/notification-channels${qs}`,
          undefined,
          reqOptions,
        );
      },

      createChannel(
        payload: Partial<CreateNotificationChannelRequest> &
          Pick<CreateNotificationChannelRequest, 'teamId' | 'name' | 'channelType'>,
        reqOptions?: RequestOptions,
      ): Promise<CreateNotificationChannelResponse> {
        const { teamId, ...body } = payload;
        return request<CreateNotificationChannelResponse>(
          'POST',
          `/teams/${encodeSegment(teamId)}/notification-channels`,
          body,
          reqOptions,
        );
      },

      updateChannel(
        payload: Partial<UpdateNotificationChannelRequest> &
          Pick<UpdateNotificationChannelRequest, 'teamId' | 'id'>,
        reqOptions?: RequestOptions,
      ): Promise<UpdateNotificationChannelResponse> {
        const { teamId, id, ...body } = payload;
        return request<UpdateNotificationChannelResponse>(
          'PATCH',
          `/teams/${encodeSegment(teamId)}/notification-channels/${encodeSegment(id)}`,
          body,
          reqOptions,
        );
      },

      deleteChannel(
        teamId: string,
        id: string,
        reqOptions?: RequestOptions,
      ): Promise<DeleteNotificationChannelResponse> {
        return request<DeleteNotificationChannelResponse>(
          'DELETE',
          `/teams/${encodeSegment(teamId)}/notification-channels/${encodeSegment(id)}`,
          undefined,
          reqOptions,
        );
      },

      testChannel(
        payload: Partial<TestNotificationChannelRequest> &
          Pick<TestNotificationChannelRequest, 'teamId' | 'id'>,
        reqOptions?: RequestOptions,
      ): Promise<TestNotificationChannelResponse> {
        const { teamId, id, ...body } = payload;
        return request<TestNotificationChannelResponse>(
          'POST',
          `/teams/${encodeSegment(teamId)}/notification-channels/${encodeSegment(id)}/test`,
          body,
          reqOptions,
        );
      },

      listRules(
        params: { teamId: string; page?: Partial<PageRequest> } & Partial<
          Omit<ListAlertRulesRequest, 'teamId' | 'page'>
        >,
        reqOptions?: RequestOptions,
      ): Promise<ListAlertRulesResponse> {
        const qs = buildQueryString({ enabled: params.enabled }, params.page);
        return request<ListAlertRulesResponse>(
          'GET',
          `/teams/${encodeSegment(params.teamId)}/alert-rules${qs}`,
          undefined,
          reqOptions,
        );
      },

      createRule(
        payload: Partial<CreateAlertRuleRequest> &
          Pick<CreateAlertRuleRequest, 'teamId' | 'name'>,
        reqOptions?: RequestOptions,
      ): Promise<CreateAlertRuleResponse> {
        const { teamId, ...body } = payload;
        return request<CreateAlertRuleResponse>(
          'POST',
          `/teams/${encodeSegment(teamId)}/alert-rules`,
          body,
          reqOptions,
        );
      },

      updateRule(
        payload: Partial<UpdateAlertRuleRequest> &
          Pick<UpdateAlertRuleRequest, 'teamId' | 'id'>,
        reqOptions?: RequestOptions,
      ): Promise<UpdateAlertRuleResponse> {
        const { teamId, id, ...body } = payload;
        return request<UpdateAlertRuleResponse>(
          'PATCH',
          `/teams/${encodeSegment(teamId)}/alert-rules/${encodeSegment(id)}`,
          body,
          reqOptions,
        );
      },

      deleteRule(
        teamId: string,
        id: string,
        reqOptions?: RequestOptions,
      ): Promise<DeleteAlertRuleResponse> {
        return request<DeleteAlertRuleResponse>(
          'DELETE',
          `/teams/${encodeSegment(teamId)}/alert-rules/${encodeSegment(id)}`,
          undefined,
          reqOptions,
        );
      },

      listDeliveries(
        params: { teamId: string; page?: Partial<PageRequest> } & Partial<
          Omit<ListAlertDeliveriesRequest, 'teamId' | 'page'>
        >,
        reqOptions?: RequestOptions,
      ): Promise<ListAlertDeliveriesResponse> {
        const qs = buildQueryString(
          {
            alertRuleId: params.alertRuleId,
            channelId: params.channelId,
            status: params.status,
          },
          params.page,
        );
        return request<ListAlertDeliveriesResponse>(
          'GET',
          `/teams/${encodeSegment(params.teamId)}/alert-deliveries${qs}`,
          undefined,
          reqOptions,
        );
      },
    },
  };
}

export type SecraApiClient = ReturnType<typeof createApiClient>;

export const apiClient: SecraApiClient = createApiClient();

export type {
  Advisory,
  AlertDelivery,
  AlertRule,
  APIToken,
  Asset,
  AuditLog,
  CollectorRun,
  CVEDossier,
  DashboardStats,
  Exposure,
  NotificationChannel,
  Source,
  Team,
  TeamMember,
  TriageNote,
  TriageRecord,
  User,
  Vulnerability,
};
