import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, query } from "./api";

afterEach(() => vi.unstubAllGlobals());

describe("query", () => {
  it("omits empty optional filters and preserves pagination", () => {
    expect(query({ page: 2, page_size: 20, search: "", status: undefined })).toBe("page=2&page_size=20");
  });

  it("encodes user-provided filters", () => {
    expect(query({ search: "BAT 001", status: "approved" })).toBe("search=BAT+001&status=approved");
  });
});

describe("api error contracts", () => {
  it('rejects missing read data without inventing zero counts and allows message-only commands', async () => {
    vi.stubGlobal('fetch', vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ success: true })))
      .mockResolvedValueOnce(new Response('null'))
      .mockResolvedValueOnce(new Response(JSON.stringify({ success: true, message: 'done' }))));
    await expect(api('/api/dashboard')).rejects.toMatchObject({ code: 'UNREADABLE_RESPONSE' });
    await expect(api('/api/dashboard')).rejects.toMatchObject({ code: 'UNREADABLE_RESPONSE' });
    await expect(api('/api/auth/logout', { method: 'POST' })).resolves.toMatchObject({ success: true });
  });
  it("turns an invalid login into an explicit authentication error", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(
      JSON.stringify({ success: false, error: "用户名或密码错误" }), { status: 401 },
    )));

    await expect(api("/api/auth/login", { method: "POST" })).rejects.toMatchObject({
      code: "AUTH_INVALID_CREDENTIALS",
      status: 401,
      detail: "用户名或密码错误",
      message: "AUTH_INVALID_CREDENTIALS (HTTP 401): 用户名或密码错误",
    } satisfies Partial<ApiError>);
  });

  it("preserves FastAPI validation detail and maps it to a stable code", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(
      JSON.stringify({ detail: [{ msg: "字段格式无效" }] }), { status: 422 },
    )));

    await expect(api("/api/auth/register", { method: "POST" })).rejects.toMatchObject({
      code: "VALIDATION_FAILED",
      detail: "字段格式无效",
    } satisfies Partial<ApiError>);
  });

  it("maps rate limits, network failures, malformed responses, and application rejections", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(new Response(
      JSON.stringify({ success: false, error: "登录尝试过于频繁" }), { status: 429 },
    )).mockRejectedValueOnce(new TypeError("offline")).mockResolvedValueOnce(new Response(
      "not-json", { status: 502 },
    )).mockResolvedValueOnce(new Response(
      JSON.stringify({ success: false, error: "MFA_REQUIRED" }), { status: 200 },
    )));

    await expect(api("/api/auth/login", { method: "POST" })).rejects.toMatchObject({ code: "RATE_LIMITED" });
    await expect(api("/api/dashboard")).rejects.toMatchObject({ code: "NETWORK_UNREACHABLE", status: 0 });
    await expect(api("/api/dashboard")).rejects.toMatchObject({ code: "UNREADABLE_RESPONSE", status: 502 });
    await expect(api("/api/auth/login", { method: "POST" })).rejects.toMatchObject({ code: "MFA_REQUIRED", status: 200 });
  });
});
