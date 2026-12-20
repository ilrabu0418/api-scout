"""defend.py — HTTP 응답 하나가 봇 차단/캡차/속도 제한인지 분류.

Hycli(Apache-2.0, github.com/Hybirdss/Hycli) src/src/defend.rs 에서 옮김
(Class, remedy, Observation.is_json_payload, classify, body_hit).

차단 신호(상태 코드·차단 헤더·챌린지 본문)가 있을 때만 차단으로 본다. 2xx 응답에
CDN 헤더(cf-ray, server: cloudflare)가 붙어 있는 것은 정보일 뿐 차단이 아니다.
본문에 'captcha' 라는 낱말이 나온다고 차단으로 보지 않는다 — 2xx 에서는 위젯 마커와
챌린지 문구가 둘 다 있어야 Captcha.

classify(status, headers, body) -> (class, reason)
  class ∈ none | cloudflare | bot-manager | rate-limit | captcha | unknown

표준 라이브러리만 쓴다.
"""
from __future__ import annotations

NONE = "none"
CLOUDFLARE = "cloudflare"
BOT_MANAGER = "bot-manager"
RATE_LIMIT = "rate-limit"
CAPTCHA = "captcha"
UNKNOWN = "unknown"

REMEDY = {
    CLOUDFLARE: ("Cloudflare 가 직접 HTTP 요청에 챌린지를 걸었다. 같은 직접 요청을 반복하지 말고 "
                 "브라우저 경유(캡처 브라우저/CDP로 붙은 실제 크롬 세션)로 올려라."),
    BOT_MANAGER: ("봇 관리 솔루션이 직접 HTTP 요청을 막았다. 같은 요청을 반복하지 말고 브라우저 경유나 "
                  "연결된 브라우저 프로필을 써라."),
    RATE_LIMIT: "Retry-After 또는 리셋 시각까지 기다린 뒤, 횟수를 제한한 읽기 재시도만 해라.",
    CAPTCHA: ("직접 요청이 사람 확인(캡차)을 불렀다. 세션이 살아 있는 브라우저로 바꾸거나, "
              "연결된 브라우저에서 한 번 직접 통과해라."),
    UNKNOWN: ("엔드포인트가 이 전송 방식을 거부했다. 같은 요청을 반복하지 말고 브라우저 경유, "
              "SSR(HTML 내장 데이터) 추출, 다른 API 경로로 돌아가라."),
    NONE: "",
}


def remedy(cls: str) -> str:
    return REMEDY.get(cls, "")


def is_challenge(cls: str) -> bool:
    return cls in (CLOUDFLARE, BOT_MANAGER, CAPTCHA, UNKNOWN)


def _lower_headers(headers) -> dict[str, str]:
    items = headers.items() if isinstance(headers, dict) else (headers or [])
    return {str(k).lower(): str(v or "") for k, v in items}


def _is_json_payload(h: dict[str, str], body: str) -> bool:
    ct = h.get("content-type", "").lower()
    trimmed = body.lstrip()
    return ("application/json" in ct or "+json" in ct
            or trimmed.startswith("{") or trimmed.startswith("["))


def _body_hit(body: str, subs) -> bool:
    b = body.lower()
    return any(s in b for s in subs)


_WIDGET_MARKERS = (
    'class="g-recaptcha"', 'class="h-captcha"', 'class="cf-turnstile"',
    "data-sitekey=", "captcha-delivery.com", "arkoselabs.com",
)
_INTERSTITIAL_PHRASES = (
    "<title>just a moment", "verify you are human", "security check",
    "complete the security check", "pardon our interruption", "attention required",
)
_CF_BODY = ("just a moment", "cf-chl", "challenge-platform", "/turnstile/",
            "attention required! | cloudflare")
_CAPTCHA_VENDOR_BODY = ("hcaptcha.com", "recaptcha/api", "geetest", "arkoselabs",
                        '"captcha_key"', '"captcha_sitekey"', "captcha-delivery.com")


def classify(status: int, headers=None, body: str | None = None) -> tuple[str, str]:
    """(class, reason). 판정 순서는 원본 그대로 — 위에서 걸리면 바로 끝난다."""
    status = int(status or 0)
    h = _lower_headers(headers)
    body = body or ""
    if status == 429 or h.get("retry-after", ""):
        return RATE_LIMIT, "status-429/retry-after"
    if status < 400:
        if (not _is_json_payload(h, body) and len(body) < 32_768
                and _body_hit(body, _WIDGET_MARKERS)
                and _body_hit(body, _INTERSTITIAL_PHRASES)):
            return CAPTCHA, "captcha-interstitial-2xx"
        return NONE, ""
    if h.get("cf-mitigated", ""):
        return CLOUDFLARE, "cf-mitigated"
    if _body_hit(body, _CF_BODY):
        return CLOUDFLARE, "challenge-body"
    if _body_hit(body, _CAPTCHA_VENDOR_BODY):
        return CAPTCHA, "captcha-vendor-body"
    if status in (400, 401, 404, 405, 409, 410, 422):
        return NONE, ""
    if _is_json_payload(h, body):
        return NONE, ""
    if h.get("cf-ray", "") or h.get("server", "") == "cloudflare":
        return CLOUDFLARE, "cf-block-headers"
    if "akamai" in h.get("server", "") or h.get("x-akamai-transformed", "") \
            or h.get("akamai-ref", ""):
        return BOT_MANAGER, "akamai-headers"
    if status in (403, 503):
        return UNKNOWN, "403/503-no-signal"
    return NONE, ""
