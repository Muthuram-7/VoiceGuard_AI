import type {
  CallDetailResponse,
  CallSummaryItem,
  DashboardSummary,
  Severity,
} from "../types/voiceguard";

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) || "";

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertValidSummary(data: unknown): DashboardSummary {
  if (
    !isObject(data) ||
    typeof data.total_calls !== "number" ||
    typeof data.processed_events !== "number" ||
    !isObject(data.queue_health) ||
    !isObject(data.audit_chain) ||
    !Array.isArray(data.recent_alerts)
  ) {
    throw new ApiError("Unexpected response schema from /v1/dashboard/summary", 502);
  }
  return data as unknown as DashboardSummary;
}

function assertValidCalls(data: unknown): CallSummaryItem[] {
  if (!Array.isArray(data)) {
    throw new ApiError("Unexpected response schema from /v1/dashboard/calls", 502);
  }
  return data as CallSummaryItem[];
}

function assertValidCallDetail(data: unknown): CallDetailResponse {
  if (
    !isObject(data) ||
    !isObject(data.risk_report) ||
    !Array.isArray(data.timeline)
  ) {
    throw new ApiError("Unexpected response schema from call detail endpoint", 502);
  }
  return data as unknown as CallDetailResponse;
}

async function fetchJson(path: string, signal?: AbortSignal): Promise<unknown> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      headers: { Accept: "application/json" },
      signal,
    });
  } catch {
    throw new ApiError(
      "VoiceGuard backend API is unreachable. Check that FastAPI is running on port 8000.",
      0,
    );
  }

  if (!response.ok) {
    throw new ApiError(
      `Backend returned HTTP ${response.status} for ${path}`,
      response.status,
    );
  }

  return response.json();
}

export interface TimeRangeQuery {
  startMs?: number;
  endMs?: number;
}

export async function fetchDashboardSummary(
  range: TimeRangeQuery,
  signal?: AbortSignal,
): Promise<DashboardSummary> {
  const params = new URLSearchParams();
  if (range.startMs !== undefined) params.set("start_ms", String(range.startMs));
  if (range.endMs !== undefined) params.set("end_ms", String(range.endMs));
  const qs = params.toString();
  const data = await fetchJson(`/v1/dashboard/summary${qs ? `?${qs}` : ""}`, signal);
  return assertValidSummary(data);
}

export async function fetchDashboardCalls(
  range: TimeRangeQuery,
  riskTier: Severity | "ALL",
  signal?: AbortSignal,
): Promise<CallSummaryItem[]> {
  const params = new URLSearchParams({ limit: "50" });
  if (range.startMs !== undefined) params.set("start_ms", String(range.startMs));
  if (range.endMs !== undefined) params.set("end_ms", String(range.endMs));
  if (riskTier !== "ALL") params.set("risk_tier", riskTier);
  const data = await fetchJson(`/v1/dashboard/calls?${params.toString()}`, signal);
  return assertValidCalls(data);
}

export async function fetchCallDetail(
  callId: string,
  signal?: AbortSignal,
): Promise<CallDetailResponse> {
  const data = await fetchJson(
    `/v1/dashboard/calls/${encodeURIComponent(callId)}`,
    signal,
  );
  return assertValidCallDetail(data);
}
