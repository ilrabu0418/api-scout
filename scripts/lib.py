# -*- coding: utf-8 -*-
"""캡처 파일 읽기와 요청 판정에 쓰는 공용 함수.

캡처 형식은 두 가지를 읽는다.
  - .jsonl : browse.py 가 요청이 끝날 때마다 한 줄씩 쓰는 기록 (한 줄 = HAR entry 하나)
  - .har   : 표준 HAR 1.2. browse.py 가 종료할 때 만드는 파일, 크롬 F12 에서 내보낸 파일 모두 같다.
모든 도구는 "파일 안에서 몇 번째 요청인지"(0부터)를 인덱스로 쓴다.
"""
import base64
import json
import re
import sys
from urllib.parse import urlsplit, parse_qsl, unquote

from policy import effect_of

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except Exception:
        pass

STATIC_EXT = re.compile(
    r"\.(png|jpe?g|gif|webp|svg|ico|bmp|avif|css|js|mjs|woff2?|ttf|otf|eot|"
    r"mp4|webm|mp3|wav|m4s|ts|map|html?)(\?|$)", re.I)
API_HINT = re.compile(r"(/api/|/graphql|/gql|/v\d+/|/rest/|/ajax/|\.json($|\?)|/rpc)", re.I)
JSON_CT = re.compile(r"(application/json|application/graphql|\+json|text/json)", re.I)
TEXT_CT = re.compile(r"(json|xml|text/|javascript|graphql|x-www-form-urlencoded)", re.I)

# 화면 기능과 무관한 통계·광고·오류 수집 호출. 기본 출력에서 숨긴다(--all 로 표시).
NOISE = re.compile(
    r"(google-analytics\.com|googletagmanager\.com|doubleclick\.net|googlesyndication\.com|"
    r"google\.com/(ccm|pagead|ads)|facebook\.(com|net)/tr|connect\.facebook\.net|"
    r"sentry\.io|ingest\.[a-z.]*sentry|hotjar\.|clarity\.ms|amplitude\.com|mixpanel\.com|"
    r"segment\.(io|com)|datadoghq\.|browser-intake|newrelic\.com|nr-data\.net|bugsnag\.|"
    r"criteo\.|taboola\.|adsrvr\.org|branch\.io|appsflyer\.|braze\.|onesignal\.com|"
    r"matomo|piwik|csp-report|/envelope/?(\?|$)|"
    r"veta\.naver\.com|nlog\.naver\.com|tivan\.naver\.com|wcs\.naver\.(com|net)|lcs\.naver\.com|"
    r"stat\.tiara\.|/_next/data/|"
    r"/(collect|beacon|pixel|telemetry|rum|analytics|tracking?|logging?|impression|nlog|"
    r"clientlog|errorlog|ping)(/|\?|$))", re.I)

SECRET_HEADER = re.compile(
    r"^(authorization|cookie|set-cookie|proxy-authorization)$|"
    r"(token|csrf|xsrf|secret|session|signature|auth(?!or(?!iz))|apikey|(^|-)key(-|$))", re.I)
SECRET_KEY = re.compile(
    r"(token|secret|passw|passcode|^pass$|^pw$|pwd|auth(?!or(?!iz))|session|"
    r"(?:^|[_\-.])sid(?:$|[_\-.])|signature|^sig$|^sign$|jwt|api[_-]?key|access[_-]?key|"
    r"(?:^|[_\-.])key$|credential|csrf|xsrf|otp)", re.I)
# 이름과 상관없이 값의 모양만으로 비밀값인 것 (JWT, Bearer/Basic 인증값)
SECRET_VALUE = re.compile(
    r"^(Bearer\s+\S+|Basic\s+\S+|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)$")
# 재현에 아무 영향이 없는 요청 헤더 (카탈로그에 남기지 않는다)
DROP_HEADER = re.compile(
    r"^(:.*|host|connection|content-length|accept-encoding|accept-language|user-agent|"
    r"sec-.*|pragma|cache-control|upgrade-insecure-requests|priority|dnt|te|"
    r"if-none-match|if-modified-since|sentry-trace|baggage|traceparent|tracestate|"
    r"x-datadog-.*|x-b3-.*|newrelic|x-request-id|x-amzn-trace-id)$", re.I)


def mask(value):
    return f"<secret:{len(str(value))}>"


def is_secret(key, value):
    if isinstance(value, bool) or value in (None, "", [], {}):
        return False
    if SECRET_KEY.search(str(key)):
        return True
    return isinstance(value, str) and bool(SECRET_VALUE.match(value))


def mask_obj(obj):
    """키 이름이나 값의 모양이 비밀값이면 가린다. 비밀 키 아래의 목록·객체는 통째로 가린다."""
    if isinstance(obj, dict):
        return {k: (mask(v if isinstance(v, (str, int, float)) else json.dumps(v, ensure_ascii=False))
                    if is_secret(k, v) else mask_obj(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_obj(v) for v in obj]
    if isinstance(obj, str) and SECRET_VALUE.match(obj):
        return mask(obj)
    return obj


def mask_url(url):
    """주소의 쿼리에서 비밀값만 가린다. 화면 출력용."""
    if "?" not in url:
        return url
    base, _, q = url.partition("?")
    frag = ""
    if "#" in q:
        q, _, frag = q.partition("#")
    parts = []
    for p in q.split("&"):
        k, eq, v = p.partition("=")
        parts.append(f"{k}={mask(v)}" if eq and v and is_secret(unquote(k), unquote(v)) else p)
    return base + "?" + "&".join(parts) + (("#" + frag) if frag else "")


def request_effect(method, url, headers, body):
    """실제로 보낼 요청(값을 바꾼 뒤)의 read / write / unknown."""
    try:
        return effect_of({"url": url, "method": method,
                          "requestBody": body.decode("utf-8", "replace") if body else None,
                          "requestHeaders": dict(headers or {})})
    except Exception:
        return "unknown"


def load_entries(path):
    """캡처 파일 → HAR entry 목록."""
    if path.lower().endswith(".jsonl"):
        out = []
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except Exception:
                        pass  # 쓰는 도중 잘린 마지막 줄
        return out
    with open(path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)
    if isinstance(data, dict) and "log" in data:
        return data["log"].get("entries", [])
    raise ValueError("읽을 수 없는 형식입니다. .har 또는 browse.py 의 .jsonl 을 주세요.")


def header(side, name):
    for h in (side or {}).get("headers") or []:
        if (h.get("name") or "").lower() == name.lower():
            return h.get("value") or ""
    return ""


def headers_dict(side):
    return {h.get("name", ""): h.get("value", "") for h in (side or {}).get("headers") or []
            if h.get("name") and not h["name"].startswith(":")}


def resp_ct(entry):
    res = entry.get("response") or {}
    return (res.get("content") or {}).get("mimeType") or header(res, "content-type") or ""


def resp_text(entry):
    c = (entry.get("response") or {}).get("content") or {}
    t = c.get("text") or ""
    if t and str(c.get("encoding", "")).lower() == "base64":
        try:
            return base64.b64decode(t).decode("utf-8", "replace")
        except Exception:
            return ""
    return t


def req_body_bytes(req):
    post = (req or {}).get("postData") or {}
    text = post.get("text") or ""
    if not text:
        return b""
    if str(post.get("encoding", "")).lower() == "base64":
        try:
            return base64.b64decode(text)
        except Exception:
            pass
    return text.encode("utf-8", "surrogateescape")


def req_ct(req):
    return ((req or {}).get("postData") or {}).get("mimeType") or header(req, "content-type") or ""


def is_api(entry):
    req = entry.get("request") or {}
    url = req.get("url", "")
    if not url.startswith("http"):
        return False
    rtype = (entry.get("_resourceType") or "").lower()
    ct = resp_ct(entry)
    path = urlsplit(url).path
    is_json = bool(JSON_CT.search(ct))
    static = STATIC_EXT.search(path)
    if static and not is_json and not re.search(r"\.html?$", path, re.I):
        return False         # fetch 로 미리 받는 css·js·이미지는 API 가 아니다
    if rtype in ("xhr", "fetch", "eventsource", "websocket"):
        return True          # 주소가 .html 로 끝나도 스크립트가 부른 것이면 API 다
    if static and not is_json:
        return False
    if rtype in ("image", "font", "stylesheet", "media", "script"):
        return False
    if is_json or API_HINT.search(url):
        return True
    if req.get("method", "").upper() in ("POST", "PUT", "PATCH", "DELETE"):
        return True
    return False


def is_noise(entry):
    return bool(NOISE.search((entry.get("request") or {}).get("url", "")))


def norm_path(path):
    p = re.sub(r"/\d{3,}(?=/|$)", "/{id}", path)   # /1/, /v2/ 같은 버전 자리는 그대로 둔다
    p = re.sub(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=/|$)", "/{uuid}", p, flags=re.I)
    p = re.sub(r"/[0-9a-f]{16,}(?=/|$)", "/{hash}", p, flags=re.I)
    return p


def endpoint_key(entry):
    u = urlsplit((entry.get("request") or {}).get("url", ""))
    return f"{u.netloc}{norm_path(u.path)}"


def entry_effect(entry):
    """read / write / unknown. unknown 은 '읽기라는 증거가 없음'이라 쓰기와 같이 조심해서 다룬다."""
    req = entry.get("request") or {}
    h = headers_dict(req)
    ct = req_ct(req)
    if ct and not any(k.lower() == "content-type" for k in h):
        h["content-type"] = ct
    raw = req_body_bytes(req)
    body = raw.decode("utf-8", "replace") if raw else None
    try:
        return effect_of({"url": req.get("url", ""), "method": req.get("method", "GET"),
                          "requestBody": body, "requestHeaders": h})
    except Exception:
        return "unknown"


def multipart_parts(req):
    """multipart 본문을 파트 목록으로. [{name, filename, type, size, value}]"""
    raw = req_body_bytes(req)
    ct_raw = req_ct(req)
    m = re.search(r"boundary=([^;\s]+)", ct_raw)
    bd = m.group(1).strip('"') if m else None
    if not bd:
        m2 = re.match(rb"--([^\r\n]+)\r\n", raw)
        bd = m2.group(1).decode("latin-1") if m2 else None
    if not bd:
        return None
    parts = []
    for chunk in raw.split(b"--" + bd.encode("latin-1")):
        if len(chunk) < 8:
            continue
        head, _, body = chunk.partition(b"\r\n\r\n")
        hs = head.decode("utf-8", "replace")
        name = re.search(r'name="([^"]*)"', hs)
        if not name:
            continue
        fn = re.search(r'filename="([^"]*)"', hs)
        pct = re.search(r"Content-Type:\s*([^\r\n]+)", hs, re.I)
        body = body[:-2] if body.endswith(b"\r\n") else body
        part = {"name": name.group(1), "size": len(body)}
        if fn:
            part["filename"] = fn.group(1)
            part["type"] = pct.group(1).strip() if pct else ""
        else:
            part["value"] = body.decode("utf-8", "replace")[:300]
        parts.append(part)
    return parts


def describe_body(req):
    """요청 본문을 구조로 풀어 준다. {kind, ...} 또는 None.

    multipart 는 파일 파트와 글자 파트를 모두 나열한다. 글자 파트 하나만 빠져도 재현이 실패한다.
    """
    raw = req_body_bytes(req)
    if not raw:
        size = ((req or {}).get("postData") or {}).get("_size") or 0
        return {"kind": "binary", "size": size} if size else None
    ct = req_ct(req).lower()
    if "multipart/form-data" in ct:
        parts = multipart_parts(req)
        return {"kind": "multipart", "size": len(raw), "parts": parts or []}
    txt = raw.decode("utf-8", "replace")
    if "json" in ct or txt.lstrip()[:1] in ("{", "["):
        try:
            return {"kind": "json", "size": len(raw), "value": json.loads(txt)}
        except Exception:
            pass
    if "x-www-form-urlencoded" in ct:
        return {"kind": "form", "size": len(raw),
                "fields": dict(parse_qsl(txt, keep_blank_values=True))}
    return {"kind": "text", "size": len(raw), "value": txt[:2000]}


def body_summary(desc):
    """describe_body 결과 → 사람이 읽는 줄 목록."""
    if not desc:
        return []
    k = desc["kind"]
    if desc.get("omitted"):
        extra = (", 필드: " + ", ".join(desc["fields"])) if desc.get("fields") else ""
        return [f"{k} 본문 {desc['size']:,}B (내용은 기록하지 않음{extra})"]
    if k == "multipart":
        out = [f"multipart/form-data, 총 {desc['size']:,}B"]
        for p in desc["parts"]:
            if "filename" in p:
                out.append(f"   - {p['name']} = [파일] {p['filename']} ({p.get('type') or '?'}, {p['size']:,}B)")
            else:
                out.append(f"   - {p['name']} = {p['value'][:80]!r}")
        return out
    if k == "json":
        v = desc["value"]
        if isinstance(v, dict):
            return ["JSON 필드: " + ", ".join(list(v.keys())[:25])]
        if isinstance(v, list):
            head = v[0] if v else None
            if isinstance(head, dict):
                return [f"JSON 배열({len(v)}), 항목 필드: " + ", ".join(list(head.keys())[:20])]
            return [f"JSON 배열({len(v)})"]
        return [f"JSON 값: {str(v)[:100]}"]
    if k == "form":
        return ["폼 필드: " + ", ".join(desc["fields"].keys())]
    if k == "binary":
        return [f"바이너리 본문 {desc['size']:,}B (내용은 기록하지 않음)"]
    return [f"본문 {desc['size']:,}B: {desc['value'][:150]}"]


def json_or_none(text):
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


def top_keys(obj):
    if isinstance(obj, dict):
        return list(obj.keys())[:20]
    if isinstance(obj, list) and obj and isinstance(obj[0], dict):
        return ["[] " + k for k in list(obj[0].keys())[:20]]
    return []


def shape(obj, depth=3):
    """응답 구조만 남긴 스케치(값은 타입 이름으로). 카탈로그에 넣는다."""
    if isinstance(obj, dict):
        if depth <= 0:
            return "object"
        return {k: shape(v, depth - 1) for k, v in list(obj.items())[:30]}
    if isinstance(obj, list):
        if not obj:
            return []
        return [shape(obj[0], depth - 1) if depth > 0 else "…"]
    if isinstance(obj, bool):
        return "bool"
    if isinstance(obj, (int, float)):
        return "number"
    if obj is None:
        return "null"
    return "string"


def find_paths(obj, needle, path="$", out=None, limit=8):
    """JSON 안에서 needle 이 들어 있는 값의 경로를 찾는다. 예: $.result.items[3].name"""
    out = [] if out is None else out
    if len(out) >= limit:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            if needle in str(k).lower():
                out.append(f"{path}.{k} (키)")
            find_paths(v, needle, f"{path}.{k}", out, limit)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            find_paths(v, needle, f"{path}[{i}]", out, limit)
            if len(out) >= limit:
                break
    elif obj is not None and needle in str(obj).lower():
        out.append(f"{path} = {str(obj)[:60]!r}")
    return out
