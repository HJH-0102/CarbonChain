export interface ApiEnvelope<T> {
  success: boolean;
  data: T;
  message?: string;
  error?: string;
  detail?: string | { msg?: string }[];
  meta?: Record<string, unknown>;
}

export type ApiErrorCode =
  | "NETWORK_UNREACHABLE"
  | "UNREADABLE_RESPONSE"
  | "BAD_REQUEST"
  | "AUTH_INVALID_CREDENTIALS"
  | "AUTHENTICATION_REQUIRED"
  | "ACCESS_DENIED"
  | "RESOURCE_NOT_FOUND"
  | "STATE_CONFLICT"
  | "RESOURCE_GONE"
  | "VALIDATION_FAILED"
  | "RATE_LIMITED"
  | "SERVER_ERROR"
  | "MFA_REQUIRED"
  | "APPLICATION_REJECTED";

export class ApiError extends Error {
  constructor(
    public readonly code: ApiErrorCode,
    public readonly status: number,
    public readonly detail: string,
  ) {
    super(`${code}${status ? ` (HTTP ${status})` : ""}: ${detail}`);
    this.name = "ApiError";
  }
}

function responseDetail(payload: ApiEnvelope<unknown>): string {
  const value = payload.error || payload.message || payload.detail;
  if (typeof value === "string" && value.trim()) return value.trim();
  if (Array.isArray(value)) {
    return value
      .map(item => item?.msg)
      .filter((item): item is string => Boolean(item))
      .join("；");
  }
  return "";
}

function errorCode(path: string, status: number, detail: string, applicationRejected: boolean): ApiErrorCode {
  if (status === 401 && path === "/api/auth/login") return "AUTH_INVALID_CREDENTIALS";
  const httpCode = ({
    400: "BAD_REQUEST",
    401: "AUTHENTICATION_REQUIRED",
    403: "ACCESS_DENIED",
    404: "RESOURCE_NOT_FOUND",
    409: "STATE_CONFLICT",
    410: "RESOURCE_GONE",
    422: "VALIDATION_FAILED",
    429: "RATE_LIMITED",
  } as Record<number, ApiErrorCode>)[status] || (status >= 500 ? "SERVER_ERROR" : undefined);
  if (httpCode) return httpCode;
  if (applicationRejected && detail === "MFA_REQUIRED") return "MFA_REQUIRED";
  return "APPLICATION_REJECTED";
}

function defaultDetail(code: ApiErrorCode): string {
  return ({
    BAD_REQUEST: "请求参数不符合要求",
    AUTH_INVALID_CREDENTIALS: "用户名或密码错误",
    AUTHENTICATION_REQUIRED: "登录状态无效或已过期",
    ACCESS_DENIED: "当前账号无权执行此操作",
    RESOURCE_NOT_FOUND: "请求的资源不存在",
    STATE_CONFLICT: "当前数据状态不允许此操作",
    RESOURCE_GONE: "请求的资源已失效",
    VALIDATION_FAILED: "提交内容未通过校验",
    RATE_LIMITED: "操作过于频繁，请稍后重试",
    SERVER_ERROR: "服务器处理失败，请稍后重试",
    MFA_REQUIRED: "需要动态验证码或恢复码",
    APPLICATION_REJECTED: "操作未被系统接受",
    NETWORK_UNREACHABLE: "无法连接服务，请检查网络后重试",
    UNREADABLE_RESPONSE: "服务返回了无法识别的响应",
  } as Record<ApiErrorCode, string>)[code];
}

function csrfToken() {
  if (typeof document === "undefined") return "";
  const item = document.cookie.split("; ").find(value => value.startsWith("carbonchain_csrf="));
  return item ? decodeURIComponent(item.split("=").slice(1).join("=")) : "";
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<ApiEnvelope<T>> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  const csrf = csrfToken();
  if (csrf && init.method && !["GET", "HEAD", "OPTIONS"].includes(init.method.toUpperCase())) {
    headers.set("X-CSRF-Token", csrf);
  }
  let response: Response;
  try {
    response = await fetch(path, { ...init, headers, credentials: "same-origin" });
  } catch {
    throw new ApiError("NETWORK_UNREACHABLE", 0, defaultDetail("NETWORK_UNREACHABLE"));
  }
  let payload: ApiEnvelope<T>;
  try {
    payload = await response.json();
  } catch {
    throw new ApiError("UNREADABLE_RESPONSE", response.status, defaultDetail("UNREADABLE_RESPONSE"));
  }
  if (!payload || typeof payload !== 'object') {
    throw new ApiError('UNREADABLE_RESPONSE', response.status, defaultDetail('UNREADABLE_RESPONSE'));
  }
  if (!response.ok || payload.success === false) {
    const detail = responseDetail(payload) || defaultDetail(
      errorCode(path, response.status, "", payload.success === false),
    );
    throw new ApiError(
      errorCode(path, response.status, detail, payload.success === false),
      response.status,
      detail,
    );
  }
  if (payload.success !== true || ((init.method || 'GET').toUpperCase() === 'GET' && (!Object.hasOwn(payload, 'data') || payload.data == null))) {
    throw new ApiError('UNREADABLE_RESPONSE', response.status, defaultDetail('UNREADABLE_RESPONSE'));
  }
  return payload as ApiEnvelope<T>;
}

export function query(params: Record<string, string | number | undefined>) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== "") search.set(key, String(value));
  });
  return search.toString();
}
