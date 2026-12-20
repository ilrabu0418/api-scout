"""policy.py — 캡처된 요청이 읽기인지 쓰기인지 판정 (replay/check 안전장치).

Hycli(Apache-2.0, github.com/Hybirdss/Hycli) src/src/policy.rs 에서 옮김
(dangerous_intent, operation_effect, request_headers_effect, graphql_document_effect,
graphql_depth_is_bounded, nested_change_intent, INTENT_KEYS).

원본은 선언된 스펙(op.effect + evidence)을 기준으로 판정한다. 우리는 스펙 대신
"실제로 관찰된 요청"을 증거로 쓴다 — 그래서 GET/HEAD/OPTIONS 와 단일 GraphQL query 는
관찰 자체를 읽기 증거로 보고 read, 이름만으로 읽기인지 알 수 없는 POST 는 unknown.

effect_of(req) -> "read" | "write" | "unknown"
  req = 요청 dict (url, method, requestBody, requestHeaders).

표준 라이브러리만 쓴다.
"""
from __future__ import annotations

import json
import re
from urllib.parse import unquote, urlsplit, parse_qsl

READ, WRITE, UNKNOWN = "read", "write", "unknown"


def combine(a: str, b: str) -> str:
    """write 가 하나라도 있으면 write, unknown 이 있으면 unknown, 아니면 read."""
    if WRITE in (a, b):
        return WRITE
    if UNKNOWN in (a, b):
        return UNKNOWN
    return READ


# ---------------------------------------------------------------------------
# dangerous_intent — 전송 방식이 GET 이어도 이름이 "바꾸는 일"이면 쓰기
# ---------------------------------------------------------------------------

CHANGES = frozenset([
    "add", "edit", "change", "toggle", "commit", "upsert", "redeem", "confirm",
    "authorize", "login", "signin", "logout", "logoff", "signout", "delete",
    "remove", "destroy", "erase", "purge", "drop", "create", "insert", "update",
    "patch", "submit", "send", "publish", "unpublish", "upload", "transfer",
    "purchase", "checkout", "pay", "vote", "like", "unlike", "follow", "unfollow",
    "subscribe", "unsubscribe", "revoke", "reset", "activate", "deactivate",
    "enable", "disable", "execute", "trigger", "accept", "reject", "approve",
    "invite", "cancel", "terminate", "stop", "restart", "save", "markread",
    "markseen", "increment",
])
_PHRASES = ("sign-out", "log-out", "mark-as-read", "mark-as-seen")
_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM = re.compile(r"[^a-z0-9]")

INTENT_KEYS = ("action", "operation", "op", "method", "command", "mode")


def dangerous_intent(value: str) -> bool:
    # 원본: form_urlencoded 로 "x=<value>" 를 풀되 '+' 는 글자 그대로 둔다.
    # 첫 '&' 앞까지만 값으로 읽히는 것도 원본과 같다.
    decoded = unquote(str(value).split("&", 1)[0], errors="replace")
    camel = _CAMEL.sub(r"\1-\2", decoded)
    lower = camel.lower()
    words = _NON_ALNUM.split(lower)
    return any(w in CHANGES for w in words) or any(p in lower for p in _PHRASES)


def nested_change_intent(value) -> bool:
    """JSON 값 안 어디든 INTENT_KEYS 키에 '바꾸는' 값이 있으면 True (재귀)."""
    if isinstance(value, dict):
        return any(
            (str(k).lower() in INTENT_KEYS and isinstance(v, str) and dangerous_intent(v))
            or nested_change_intent(v)
            for k, v in value.items())
    if isinstance(value, list):
        return any(nested_change_intent(v) for v in value)
    return False


# ---------------------------------------------------------------------------
# method-override 헤더 — 중간 서버가 실제 메서드/대상을 바꿀 수 있으면 읽기 증거가 아님
# ---------------------------------------------------------------------------

_OVERRIDE_HEADERS = frozenset([
    "x-http-method-override", "x-http-method", "x-method-override",
    "x-original-url", "x-rewrite-url",
])


def request_headers_effect(headers) -> str:
    items = headers.items() if isinstance(headers, dict) else (headers or [])
    if any(str(name).lower() in _OVERRIDE_HEADERS for name, _ in items):
        return UNKNOWN
    return READ


# ---------------------------------------------------------------------------
# GraphQL 문서 판정 — mutation/subscription 이 있으면 write, query 정확히 1개면 read
# ---------------------------------------------------------------------------

def graphql_depth_is_bounded(body: str) -> bool:
    """주석·문자열 밖의 괄호 깊이가 32 이하인지. 문법 검사는 파서 몫."""
    b = body
    n = len(b)
    at = 0
    depth = 0
    while at < n:
        c = b[at]
        if c == "#":
            while at < n and b[at] not in "\r\n":
                at += 1
            continue
        if c == '"':
            block = b.startswith('"""', at)
            at += 3 if block else 1
            closed = False
            while at < n:
                if block and b.startswith('\\"""', at):
                    at += 4
                elif not block and b[at] == "\\":
                    at += 2
                elif block and b.startswith('"""', at):
                    at += 3
                    closed = True
                    break
                elif not block and b[at] == '"':
                    at += 1
                    closed = True
                    break
                else:
                    at += 1
            if not closed:
                return True  # 여기서 문법이 깨지므로 뒤쪽 구조는 실행될 수 없다
            continue
        if c in "{[(":
            depth += 1
            if depth > 32:
                return False
        elif c in "}])":
            if depth == 0:
                return True  # 짝 없는 닫는 괄호 — 파서가 거부한다
            depth -= 1
        at += 1
    return True


class _GqlError(Exception):
    pass


_GQL_TOKEN = re.compile(
    r'(?P<ws>[\s,\uFEFF]+)|(?P<comment>#[^\r\n]*)'
    r'|(?P<block>"""(?:\\"""|(?!""").)*?""")'
    r'|(?P<str>"(?:\\.|[^"\\\r\n])*")'
    r'|(?P<spread>\.\.\.)'
    r'|(?P<num>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)'
    r'|(?P<name>[_A-Za-z][_0-9A-Za-z]*)'
    r'|(?P<punct>[!$&()\:=@\[\]{|}])', re.S)


def _gql_tokens(src: str) -> list[tuple[str, str]]:
    out = []
    pos = 0
    while pos < len(src):
        m = _GQL_TOKEN.match(src, pos)
        if not m:
            raise _GqlError(f"bad char at {pos}")
        kind = m.lastgroup
        if kind not in ("ws", "comment"):
            out.append((kind, m.group()))
        pos = m.end()
    return out


class _GqlParser:
    """graphql-parser 의 parse_query 가 받는 실행 문서(operation/fragment)만 파싱."""

    def __init__(self, src: str):
        self.t = _gql_tokens(src)
        self.i = 0

    def peek(self, value=None, kind=None):
        if self.i >= len(self.t):
            return False
        k, v = self.t[self.i]
        return (value is None or v == value) and (kind is None or k == kind)

    def take(self, value=None, kind=None) -> str:
        if not self.peek(value, kind):
            raise _GqlError(f"expected {value or kind} at token {self.i}")
        self.i += 1
        return self.t[self.i - 1][1]

    def document(self) -> list[str]:
        ops = []
        if not self.t:
            raise _GqlError("empty document")
        while self.i < len(self.t):
            if self.peek("{"):
                self.selection_set()
                ops.append("query")
            elif self.peek(kind="name") and self.t[self.i][1] in ("query", "mutation", "subscription"):
                kind = self.take()
                if self.peek(kind="name"):
                    self.take()
                if self.peek("("):
                    self.variable_defs()
                self.directives()
                self.selection_set()
                ops.append(kind)
            elif self.peek("fragment"):
                self.take()
                name = self.take(kind="name")
                if name == "on":
                    raise _GqlError("fragment named on")
                self.take("on")
                self.take(kind="name")
                self.directives()
                self.selection_set()
            else:
                raise _GqlError(f"unexpected definition at token {self.i}")
        return ops

    def variable_defs(self):
        self.take("(")
        while not self.peek(")"):
            self.take("$")
            self.take(kind="name")
            self.take(":")
            self.type_ref()
            if self.peek("="):
                self.take()
                self.value(const=True)
            self.directives()
        self.take(")")

    def type_ref(self):
        if self.peek("["):
            self.take()
            self.type_ref()
            self.take("]")
        else:
            self.take(kind="name")
        if self.peek("!"):
            self.take()

    def directives(self):
        while self.peek("@"):
            self.take()
            self.take(kind="name")
            if self.peek("("):
                self.arguments()

    def arguments(self):
        self.take("(")
        if self.peek(")"):
            raise _GqlError("empty arguments")
        while not self.peek(")"):
            self.take(kind="name")
            self.take(":")
            self.value()
        self.take(")")

    def value(self, const=False):
        if self.peek("$"):
            if const:
                raise _GqlError("variable in const")
            self.take()
            self.take(kind="name")
        elif self.peek("["):
            self.take()
            while not self.peek("]"):
                self.value(const)
            self.take("]")
        elif self.peek("{"):
            self.take()
            while not self.peek("}"):
                self.take(kind="name")
                self.take(":")
                self.value(const)
            self.take("}")
        elif self.peek(kind="num") or self.peek(kind="str") or self.peek(kind="block") \
                or self.peek(kind="name"):
            self.i += 1
        else:
            raise _GqlError(f"bad value at token {self.i}")

    def selection_set(self):
        self.take("{")
        if self.peek("}"):
            raise _GqlError("empty selection set")
        while not self.peek("}"):
            if self.peek("..."):
                self.take()
                if self.peek("on"):
                    self.take()
                    self.take(kind="name")
                    self.directives()
                    self.selection_set()
                elif self.peek(kind="name"):
                    self.take()
                    self.directives()
                else:
                    self.directives()
                    self.selection_set()
                continue
            self.take(kind="name")
            if self.peek(":"):
                self.take()
                self.take(kind="name")
            if self.peek("("):
                self.arguments()
            self.directives()
            if self.peek("{"):
                self.selection_set()
        self.take("}")


def parse_graphql_operations(query: str) -> list[str] | None:
    """문서 안 operation 종류 목록(['query', 'mutation', ...]). 파싱 실패면 None."""
    if not graphql_depth_is_bounded(query):
        return None
    try:
        return _GqlParser(query).document()
    except (_GqlError, RecursionError):
        return None


def graphql_document_effect(query: str, required: bool) -> str | None:
    """None = GraphQL 문서가 아님(판정 근거 없음). 그 외 read/write/unknown."""
    if not graphql_depth_is_bounded(query):
        return UNKNOWN
    ops = parse_graphql_operations(query)
    if ops is not None:
        if any(o in ("mutation", "subscription") for o in ops):
            return WRITE
        return READ if len(ops) == 1 else UNKNOWN
    head = query.lstrip()
    if required or head.startswith(("{", "#")) or any(
            head.startswith(w) for w in ("query", "mutation", "subscription", "fragment")):
        return UNKNOWN
    return None


# ---------------------------------------------------------------------------
# 요청 envelope 판정 (payload_effect 의 관찰-요청판)
# ---------------------------------------------------------------------------

def payload_effect(value) -> tuple[str, bool]:
    """구조화된 요청 본문 판정. bool = GraphQL 문서를 하나라도 판정했는지."""
    if nested_change_intent(value):
        return WRITE, False
    if isinstance(value, dict):
        lower_keys = {str(k).lower() for k in value}
        ext = value.get("extensions")
        envelope = bool(lower_keys & {"operationname", "queryid", "persistedquery"}) or (
            isinstance(ext, dict) and any(str(k).lower() == "persistedquery" for k in ext))
        q = value.get("query")
        q_effect = graphql_document_effect(q, envelope) if isinstance(q, str) else None
        effect = q_effect if q_effect is not None else (UNKNOWN if envelope else READ)
        document = q_effect is not None
        for k, v in value.items():
            if q_effect is not None and k in ("variables", "extensions"):
                continue
            nested, nested_doc = payload_effect(v)
            effect = combine(effect, nested)
            document = document or nested_doc
        return effect, document
    if isinstance(value, list):
        effect, document = READ, False
        for v in value:
            nested, nested_doc = payload_effect(v)
            effect = combine(effect, nested)
            document = document or nested_doc
        return effect, document
    return READ, False


def _header(headers, name: str) -> str:
    for k, v in (headers or {}).items():
        if str(k).lower() == name:
            return str(v or "")
    return ""


def _parse_body(body: str | None, content_type: str):
    """요청 본문 → (JSON 값 | 폼 dict | None, 파싱 성공 여부)."""
    if not body:
        return None, True
    ct = content_type.lower()
    if "x-www-form-urlencoded" in ct:
        fields: dict = {}
        for k, v in parse_qsl(body, keep_blank_values=True):
            try:
                val = v if k == "query" else json.loads(v)
            except Exception:
                val = v
            fields[k] = val if k not in fields else [fields[k], val]
        return fields, True
    try:
        return json.loads(body), True
    except Exception:
        return None, False


def effect_of(req: dict) -> str:
    """관찰된 요청 하나의 효과: "read" | "write" | "unknown"."""
    url = req.get("url", "") or ""
    method = (req.get("method") or "GET").upper()
    headers = req.get("requestHeaders") or {}
    body = req.get("requestBody")
    ct = _header(headers, "content-type") or (req.get("requestContentType") or "")
    try:
        sp = urlsplit(url)
    except Exception:
        return UNKNOWN
    path = sp.path or "/"

    # multipart 파일 업로드
    if "multipart/form-data" in ct.lower():
        if body is None or 'filename="' in str(body):
            return WRITE
    if dangerous_intent(path):
        return WRITE

    parsed, body_ok = _parse_body(body, ct)

    # GraphQL operationName 은 원본의 op.name 자리 — 이름이 "바꾸는 일"이면 쓰기
    names = []
    for item in (parsed if isinstance(parsed, list) else [parsed]):
        if isinstance(item, dict) and isinstance(item.get("operationName"), str):
            names.append(item["operationName"])
    query_args = dict(parse_qsl(sp.query, keep_blank_values=True))
    if isinstance(query_args.get("operationName"), str):
        names.append(query_args["operationName"])
    if any(dangerous_intent(n) for n in names):
        return WRITE

    if method in ("PUT", "PATCH", "DELETE"):
        return WRITE

    # 쿼리 + 본문 최상위 필드 = 원본의 resolved args
    resolved: dict = dict(query_args)
    if isinstance(parsed, dict):
        for k, v in parsed.items():
            resolved.setdefault(k, v if isinstance(v, str) else json.dumps(v))
    for k, v in resolved.items():
        if str(k).lower() in INTENT_KEYS and isinstance(v, str) and dangerous_intent(v):
            return WRITE
    for v in resolved.values():
        try:
            if isinstance(v, str) and nested_change_intent(json.loads(v)):
                return WRITE
        except Exception:
            pass
    if parsed is not None and nested_change_intent(parsed):
        return WRITE

    header_effect = request_headers_effect(headers)
    lower_path = path.lower()
    is_graphql_path = "graphql" in lower_path or lower_path.endswith("/gql")

    if method in ("POST", "GET"):
        if parsed is not None and not isinstance(parsed, (str, int, float, bool)):
            body_effect, document = payload_effect(parsed)
            q = query_args.get("query")
            if isinstance(q, str):
                qe = graphql_document_effect(q, is_graphql_path)
                if qe is not None:
                    body_effect = combine(body_effect, qe) if document else qe
                    document = True
            if document:
                return combine(body_effect, header_effect)
            if body_effect == WRITE:
                return WRITE
        elif isinstance(query_args.get("query"), str):
            qe = graphql_document_effect(query_args["query"], is_graphql_path)
            if qe is not None:
                return combine(qe, header_effect)
        if is_graphql_path:
            return UNKNOWN
        if not body_ok:
            return UNKNOWN if method == "POST" else combine(READ, header_effect)

    if method in ("GET", "HEAD", "OPTIONS"):
        return combine(READ, header_effect)
    return UNKNOWN
