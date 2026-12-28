"""中间件：日志、计时、全局错误处理、认证"""
import time
import uuid
import traceback
from collections import defaultdict, deque
from fastapi import Request, HTTPException
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
import logging
from prometheus_client import Counter, Histogram

logger = logging.getLogger("carbonchain")
HTTP_REQUESTS = Counter(
    "carbonchain_http_requests_total", "HTTP requests", ["method", "route", "status"]
)
HTTP_DURATION = Histogram(
    "carbonchain_http_request_duration_seconds", "HTTP request duration", ["method", "route"]
)


class LoginRateLimitMiddleware(BaseHTTPMiddleware):
    """Throttle failed logins per IP and username without blocking account switching."""

    def __init__(self, app, attempts: int = 10, window_seconds: int = 300):
        super().__init__(app)
        self.attempts = attempts
        self.window_seconds = window_seconds
        self._requests = defaultdict(deque)

    async def dispatch(self, request: Request, call_next):
        if request.method == "POST" and request.url.path == "/api/auth/login":
            client = request.client.host if request.client else "unknown"
            try:
                username = str((await request.json()).get("username", "")).strip().lower()
            except (ValueError, AttributeError):
                username = "unknown"
            key = (client, username)
            now = time.monotonic()
            bucket = self._requests[key]
            while bucket and now - bucket[0] > self.window_seconds:
                bucket.popleft()
            if len(bucket) >= self.attempts:
                return JSONResponse(
                    status_code=429,
                    content={"success": False, "error": "登录尝试过于频繁，请稍后再试"},
                    headers={"Retry-After": str(self.window_seconds)},
                )
            response = await call_next(request)
            if response.status_code in {400, 401, 403}:
                bucket.append(now)
            else:
                bucket.clear()
            return response
        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
            "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; "
            "frame-ancestors 'none'; form-action 'self'"
        )
        if request.url.path.startswith("/api/auth/"):
            response.headers["Cache-Control"] = "no-store"
        return response


class RequestTimingMiddleware(BaseHTTPMiddleware):
    """请求计时 + 全局异常捕获"""

    async def dispatch(self, request: Request, call_next):
        request_id = str(uuid.uuid4())[:12]
        start = time.perf_counter()

        try:
            response = await call_next(request)
            elapsed = (time.perf_counter() - start) * 1000
            response.headers["X-Request-ID"] = request_id
            response.headers["X-Response-Time-ms"] = f"{elapsed:.1f}"

            status = response.status_code
            route = getattr(request.scope.get("route"), "path", request.url.path)
            HTTP_REQUESTS.labels(request.method, route, str(status)).inc()
            HTTP_DURATION.labels(request.method, route).observe(elapsed / 1000)
            if status >= 400:
                logger.warning(
                    "[%s] %s %s -> %d (%.1fms)",
                    request_id, request.method, request.url.path, status, elapsed
                )
            else:
                logger.info(
                    "[%s] %s %s -> %d (%.1fms)",
                    request_id, request.method, request.url.path, status, elapsed
                )
            return response

        except HTTPException as e:
            elapsed = (time.perf_counter() - start) * 1000
            logger.warning("[%s] HTTPException: %d | %s (%s)", request_id, e.status_code, e.detail, request.url.path)
            route = getattr(request.scope.get("route"), "path", request.url.path)
            HTTP_REQUESTS.labels(request.method, route, str(e.status_code)).inc()
            HTTP_DURATION.labels(request.method, route).observe(elapsed / 1000)
            return JSONResponse(
                status_code=e.status_code,
                content={
                    "success": False,
                    "error": str(e.detail),
                    "request_id": request_id
                }
            )

        except Exception as e:
            elapsed = (time.perf_counter() - start) * 1000
            route = getattr(request.scope.get("route"), "path", request.url.path)
            HTTP_REQUESTS.labels(request.method, route, "500").inc()
            HTTP_DURATION.labels(request.method, route).observe(elapsed / 1000)
            logger.error("[%s] 未捕获异常: %s\n%s", request_id, str(e), traceback.format_exc())
            return JSONResponse(
                status_code=500,
                content={
                    "success": False,
                    "error": "服务器内部错误",
                    "request_id": request_id
                }
            )


def api_response(success: bool = True, data=None, message: str = "", error: str = "", meta: dict = None):
    """统一 API 响应格式"""
    body = {"success": success}
    if data is not None:
        body["data"] = data
    if message:
        body["message"] = message
    if error:
        body["error"] = error
    if meta:
        body["meta"] = meta
    return body
