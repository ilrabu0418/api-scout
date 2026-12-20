#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""찾은 엔드포인트를 사이트별 카탈로그에 기록하고, 나중에 다시 찾아 쓴다.

    python catalog.py find 리뷰                         # 전체 카탈로그에서 기능 이름·주소·메모 검색
    python catalog.py list [host]                       # 등록된 사이트 / 한 사이트의 엔드포인트
    python catalog.py add capture.jsonl --index 12 --name "리뷰 목록 조회" [--id review-list] [--note "..."]
    python catalog.py show <host> <id> [--curl]
    python catalog.py verify <host> <id> [--capture capture.jsonl]
    python catalog.py export <host>                     # 마크다운 문서로 출력
    python catalog.py rm <host> <id>

보관 위치: ~/.api-scout/catalog/<host>.json  (API_SCOUT_HOME 또는 --dir 로 변경)
쿠키 값·토큰·비밀번호는 기록하지 않는다. 이름과 길이만 `<secret:길이>` 로 남는다.
"""
import argparse
import copy
import json
import os
import re
import sys
import time
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

from lib import (load_entries, headers_dict, resp_ct, resp_text, describe_body, body_summary,
                 entry_effect, norm_path, json_or_none, top_keys, shape, mask, mask_obj, is_secret,
                 request_effect, SECRET_HEADER, DROP_HEADER)

MAX_BODY = 200_000    # 이보다 큰 본문은 구성만 기록한다

SECRET_MARK = re.compile(r"<secret:\d+>")


def catalog_dir(override=None):
    if override:
        p = os.path.abspath(override)
    else:
        base = os.environ.get("API_SCOUT_HOME") or os.path.join(os.path.expanduser("~"), ".api-scout")
        p = os.path.join(base, "catalog")
    os.makedirs(p, exist_ok=True)
    return p


def _file(host, d=None):
    return os.path.join(catalog_dir(d), re.sub(r"[^A-Za-z0-9._-]", "_", host) + ".json")


def load(host, d=None):
    p = _file(host, d)
    if not os.path.exists(p):
        return {"host": host, "updated_at": None, "endpoints": []}
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)


def save(cat, d=None):
    cat["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    p = _file(cat["host"], d)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cat, f, ensure_ascii=False, indent=2)
    os.replace(tmp, p)
    return p


def all_catalogs(d=None):
    out = []
    for fn in sorted(os.listdir(catalog_dir(d))):
        if fn.endswith(".json"):
            try:
                with open(os.path.join(catalog_dir(d), fn), "r", encoding="utf-8") as f:
                    out.append(json.load(f))
            except Exception:
                pass
    return out


def get(host, eid, d=None):
    for ep in load(host, d)["endpoints"]:
        if ep["id"] == eid:
            return ep
    return None


def slug(text):
    s = re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-").lower()
    return s[:50]


def build_endpoint(entry, index, capture_path, name, eid=None, note=""):
    req, res = entry.get("request") or {}, entry.get("response") or {}
    u = urlsplit(req.get("url", ""))
    # 같은 키가 여러 번 나오는 쿼리(ids=1&ids=2)를 잃지 않게 쌍 목록으로 둔다
    query = [[k, mask(v) if is_secret(k, v) else v]
             for k, v in parse_qsl(u.query, keep_blank_values=True)]
    h_all = headers_dict(req)
    headers, cookie_names = {}, []
    for k, v in h_all.items():
        lk = k.lower()
        if lk == "cookie":
            cookie_names = sorted({c.split("=", 1)[0].strip() for c in v.split(";") if "=" in c})
            continue
        if DROP_HEADER.match(lk):
            continue
        if lk == "referer":
            v = v.split("?")[0].split("#")[0]      # 주소의 쿼리에 토큰이 실려 있을 수 있다
        headers[lk] = mask(v) if (SECRET_HEADER.search(lk) or is_secret("", v)) else v
    body = describe_body(req)
    if body:
        body = copy.deepcopy(body)
        if body["kind"] == "json":
            if body["size"] > MAX_BODY:
                body = {"kind": "json", "size": body["size"], "omitted": True,
                        "fields": list(body["value"].keys())[:50] if isinstance(body["value"], dict) else []}
            else:
                body["value"] = mask_obj(body["value"])
        elif body["kind"] == "form":
            body["fields"] = {k: (mask(v) if is_secret(k, v) else v) for k, v in body["fields"].items()}
        elif body["kind"] == "multipart":
            for p in body["parts"]:
                if "value" in p and is_secret(p["name"], p["value"]):
                    p["value"] = mask(p["value"])
        elif body["kind"] == "text":
            # 구조를 모르는 본문은 어디에 비밀값이 있는지 알 수 없어 내용을 기록하지 않는다
            body = {"kind": "text", "size": body["size"], "omitted": True}
    parsed = json_or_none(resp_text(entry))
    op = ""
    if body and body.get("kind") == "json" and isinstance(body.get("value"), dict):
        op = str(body["value"].get("operationName") or "")
    return {
        "id": eid or slug(name) or slug(op) or slug(norm_path(u.path)) or f"ep-{index}",
        "name": name,
        "note": note,
        "method": req.get("method", "GET").upper(),
        "url": urlunsplit((u.scheme, u.netloc, u.path, "", "")),
        "path_pattern": norm_path(u.path),
        "operation": op,
        "query": query,
        "headers": headers,
        "cookie_names": cookie_names,
        "body": body,
        "effect": entry_effect(entry),
        "auth": "unknown",
        "response": {
            "status": res.get("status", 0),
            "type": resp_ct(entry).split(";")[0],
            "top_keys": top_keys(parsed),
            "shape": shape(parsed) if parsed is not None else None,
        },
        "captured_at": entry.get("startedDateTime") or time.strftime("%Y-%m-%dT%H:%M:%S"),
        "verified_at": None,
        "checked_at": None,
        "verify_result": None,
        "source": {"capture": os.path.abspath(capture_path), "index": index,
                   "step": entry.get("_step", "")},
    }


def query_pairs(ep):
    q = ep.get("query") or []
    return [list(p) for p in (q.items() if isinstance(q, dict) else q)]


def build_request(ep, sets=None):
    """카탈로그 항목 → (method, url, headers, body bytes, 채워야 할 값 목록, 뺀 비밀 헤더 목록).

    sets: ["page=2", "h:x-csrf-token=...", "b:title=새 제목"]
          접두어 없음 = 쿼리, h: = 헤더, b: = 본문 최상위 필드
    """
    query = query_pairs(ep)
    headers = dict(ep.get("headers") or {})
    body = copy.deepcopy(ep.get("body"))
    for s in sets or []:
        k, _, v = s.partition("=")
        if k.startswith("h:"):
            headers[k[2:].lower()] = v
        elif k.startswith("b:"):
            if body and body["kind"] == "json" and isinstance(body.get("value"), dict):
                body["value"][k[2:]] = json_or_none(v) if json_or_none(v) is not None else v
            elif body and body["kind"] == "form":
                body["fields"][k[2:]] = v
        else:
            rest = [p for p in query if p[0] != k]
            pos = next((n for n, p in enumerate(query) if p[0] == k), len(rest))
            rest.insert(min(pos, len(rest)), [k, v])
            query = rest
    missing = [f"쿼리 {k}" for k, v in query if SECRET_MARK.fullmatch(str(v))]
    dropped = [k for k, v in headers.items() if SECRET_MARK.fullmatch(str(v))]
    headers = {k: v for k, v in headers.items() if k not in dropped}
    raw = b""
    if body:
        if body.get("omitted"):
            missing.append("본문(카탈로그에는 구성만 있음. 캡처 파일로 replay.py 를 쓰세요)")
        elif body["kind"] == "json":
            txt = json.dumps(body["value"], ensure_ascii=False)
            if SECRET_MARK.search(txt):
                missing.append("본문 안의 비밀값")
            raw = txt.encode("utf-8")
        elif body["kind"] == "form":
            missing += [f"본문 {k}" for k, v in body["fields"].items() if SECRET_MARK.fullmatch(str(v))]
            raw = urlencode(body["fields"]).encode("utf-8")
        elif body["kind"] in ("multipart", "binary"):
            missing.append("파일 본문(카탈로그에는 파트 구성만 있음. 캡처 파일로 replay.py 를 쓰세요)")
    url = ep["url"] + ("?" + urlencode([tuple(p) for p in query]) if query else "")
    return ep["method"], url, headers, raw, missing, dropped


def final_effect(ep, method, url, headers, raw):
    """기록된 판정과 실제로 보낼 요청의 판정 중 더 조심스러운 쪽."""
    effs = (ep.get("effect", "unknown"), request_effect(method, url, headers, raw))
    return "write" if "write" in effs else ("unknown" if "unknown" in effs else "read")


def curl_of(ep):
    method, url, headers, raw, _, dropped = build_request(ep)
    parts = [f"curl -X {method} '{url}'"]
    for k, v in headers.items():
        parts.append(f"  -H '{k}: {v}'")
    for k in dropped:
        parts.append(f"  -H '{k}: ${k.upper().replace('-', '_')}'")
    if ep.get("cookie_names"):
        parts.append("  -H \"cookie: $COOKIE\"   # 필요한 쿠키: " + ", ".join(ep["cookie_names"][:12]))
    if raw:
        parts.append("  --data-raw '" + raw.decode("utf-8", "replace").replace("'", "'\\''")[:1500] + "'")
    return " \\\n".join(parts)


AUTH_LABEL = {"none": "쿠키·토큰 없이 호출됨", "session": "쿠키·토큰 필요", "unknown": "확인 안 함"}
EFFECT_LABEL = {"read": "읽기", "write": "쓰기 의심", "unknown": "읽기/쓰기 판정 불명"}


def print_endpoint(ep, curl=False):
    print(f"[{ep['id']}] {ep['name']}")
    print(f"  {ep['method']} {ep['url']}")
    print(f"  효과: {EFFECT_LABEL.get(ep['effect'], ep['effect'])} / 인증: {AUTH_LABEL.get(ep['auth'], ep['auth'])}")
    if ep.get("query"):
        print("  쿼리: " + ", ".join(f"{k}={v}" for k, v in query_pairs(ep)))
    if ep.get("headers"):
        print("  헤더: " + ", ".join(f"{k}={str(v)[:60]}" for k, v in ep["headers"].items()))
    if ep.get("cookie_names"):
        print("  캡처 당시 쿠키 이름: " + ", ".join(ep["cookie_names"][:15]))
    for line in body_summary(ep.get("body")):
        print("  본문: " + line if not line.startswith("   ") else "  " + line)
    r = ep.get("response") or {}
    print(f"  응답: {r.get('status')} {r.get('type')}" +
          (f" / 최상위 키: {', '.join(r.get('top_keys') or [])}" if r.get("top_keys") else ""))
    print(f"  캡처: {ep.get('captured_at')} / 마지막 성공: {ep.get('verified_at') or '없음'}"
          + (f" / 마지막 확인: {ep.get('checked_at')} ({ep.get('verify_result')})" if ep.get("verify_result") else ""))
    if ep.get("note"):
        print(f"  메모: {ep['note']}")
    if curl:
        print()
        print(curl_of(ep))


def cmd_add(a):
    entries = load_entries(a.capture)
    if not 0 <= a.index < len(entries):
        print(f"요청 번호는 0~{len(entries) - 1} 사이여야 합니다.", file=sys.stderr)
        return 2
    ep = build_endpoint(entries[a.index], a.index, a.capture, a.name, a.id, a.note or "")
    host = urlsplit(ep["url"]).netloc
    cat = load(host, a.dir)
    if not a.id:
        # id 를 자동으로 만들었는데 다른 요청과 겹치면 번호를 붙인다 (GraphQL 은 주소가 전부 같다)
        def same(x):
            return (x["method"], x["url"], x.get("operation", "")) == (ep["method"], ep["url"], ep["operation"])
        base, n = ep["id"], 1
        while any(e["id"] == ep["id"] and not same(e) for e in cat["endpoints"]):
            n += 1
            ep["id"] = f"{base}-{n}"
    old = [e for e in cat["endpoints"] if e["id"] == ep["id"]]
    cat["endpoints"] = [e for e in cat["endpoints"] if e["id"] != ep["id"]] + [ep]
    p = save(cat, a.dir)
    print(("갱신" if old else "등록") + f": {host} / {ep['id']}  →  {p}")
    print_endpoint(ep)
    return 0


def cmd_list(a):
    if a.host:
        cat = load(a.host, a.dir)
        if not cat["endpoints"]:
            print(f"{a.host} 에 등록된 엔드포인트가 없습니다.")
            return 0
        for ep in cat["endpoints"]:
            print(f"{ep['id']:28} {ep['method']:6} {ep['path_pattern'][:50]:50} "
                  f"{EFFECT_LABEL.get(ep['effect'])} / {AUTH_LABEL.get(ep['auth'])} / {ep['name']}")
        return 0
    cats = all_catalogs(a.dir)
    if not cats:
        print("카탈로그가 비어 있습니다: " + catalog_dir(a.dir))
        return 0
    for c in cats:
        print(f"{c['host']:40} 엔드포인트 {len(c['endpoints'])}개, 갱신 {c.get('updated_at')}")
    return 0


def cmd_find(a):
    kw = a.keyword.lower()
    n = 0
    for c in all_catalogs(a.dir):
        for ep in c["endpoints"]:
            hay = " ".join([c["host"], ep["id"], ep["name"], ep.get("note", ""), ep["url"],
                            " ".join((ep.get("response") or {}).get("top_keys") or [])]).lower()
            if kw in hay:
                n += 1
                print(f"{c['host']}  ", end="")
                print_endpoint(ep)
                print()
    if not n:
        print(f"'{a.keyword}' 에 맞는 항목이 없습니다. 새로 캡처해야 합니다.")
    return 0


def cmd_show(a):
    ep = get(a.host, a.id, a.dir)
    if not ep:
        print("없는 항목입니다.", file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps(ep, ensure_ascii=False, indent=2))
    else:
        print_endpoint(ep, curl=a.curl)
    return 0


def cmd_verify(a):
    from replay import fire, judge, clean_headers
    from lib import req_body_bytes
    cat = load(a.host, a.dir)
    ep = next((e for e in cat["endpoints"] if e["id"] == a.id), None)
    if not ep:
        print("없는 항목입니다.", file=sys.stderr)
        return 1
    method, url, headers, raw, missing, dropped = build_request(ep, a.set)
    eff = final_effect(ep, method, url, headers, raw)
    if eff != "read" and not a.yes_write:
        print(f"검증하지 않았습니다. 이 항목은 {EFFECT_LABEL.get(eff)}이라 다시 보내면 데이터가 바뀔 수 있습니다.\n"
              "사용자에게 확인을 받은 뒤 --yes-write 를 붙이세요.", file=sys.stderr)
        return 3
    want = set((ep.get("response") or {}).get("top_keys") or [])

    def same_shape(content):
        got = set(top_keys(json_or_none(content.decode("utf-8", "replace"))))
        return not want or bool(want & got)

    result, auth, need_session = None, ep["auth"], bool(missing)
    if eff != "read" and a.capture:
        # 쓰기 요청은 한 번만 보낸다. 쿠키 없는 시도는 건너뛰고 캡처한 세션으로 바로 확인한다.
        need_session = True
    elif not missing:
        status, rh, content, via = fire(method, url, headers, raw, retry=(eff == "read"))
        ok, why = judge(status, rh, content, method)
        print(f"쿠키·토큰 없이 호출: [{via}] {why}")
        if ok and same_shape(content):
            auth, result = "none", f"ok {status}"
        elif ok or status in (401, 403):
            need_session = True          # 응답은 왔지만 로그인 화면이거나 권한 오류다
        else:
            result = f"확인 불가: {why[:80]}"   # 429·5xx·연결 실패. 인증 방식은 판단하지 않는다
    else:
        print("비밀값이 필요한 항목이라 쿠키·토큰 없는 호출은 건너뜁니다: " + ", ".join(missing))
    if result is None and need_session and a.capture:
        entries = load_entries(a.capture)
        idx = ep["source"]["index"]
        path = urlsplit(ep["url"]).path
        cand = entries[idx] if 0 <= idx < len(entries) else None
        if not cand or urlsplit(cand["request"].get("url", "")).path != path \
                or cand["request"].get("method", "").upper() != ep["method"]:
            cand = next((e for e in entries if urlsplit(e["request"].get("url", "")).path == path
                         and e["request"].get("method", "").upper() == ep["method"]), None)
        if cand:
            status, rh, content, via = fire(ep["method"], cand["request"]["url"],
                                            clean_headers(headers_dict(cand["request"])),
                                            req_body_bytes(cand["request"]), retry=(eff == "read"))
            ok, why = judge(status, rh, content, ep["method"])
            print(f"캡처 당시 쿠키·토큰으로 호출: [{via}] {why}")
            if ok and same_shape(content):
                auth, result = "session", f"ok {status}"
            else:
                result = f"실패: {why[:80]}"
        else:
            print("캡처 파일에서 같은 요청을 찾지 못했습니다.")
    if result is None:
        result = "쿠키·토큰 필요(브라우저에서 확인할 것)"
        if auth == "unknown":
            auth = "session"
        print("쿠키·토큰 없이는 호출되지 않습니다. 로그인된 브라우저를 띄운 상태에서 확인하세요:\n"
              f"  python browse.py do call --val \"{a.host}#{a.id}\"")
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    ep["auth"], ep["verify_result"], ep["checked_at"] = auth, result, now
    if result.startswith("ok"):
        ep["verified_at"] = now
    save(cat, a.dir)
    print(f"기록: 인증={AUTH_LABEL.get(auth)}, 결과={result}")
    return 0 if result.startswith("ok") else 1


def cmd_mark(a):
    """브라우저 안에서 확인한 결과를 기록한다 (browse.py do call 뒤에 쓴다)."""
    cat = load(a.host, a.dir)
    ep = next((e for e in cat["endpoints"] if e["id"] == a.id), None)
    if not ep:
        print("없는 항목입니다.", file=sys.stderr)
        return 1
    ep["auth"], ep["verify_result"] = a.auth, a.result
    ep["checked_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    if a.result.lower().startswith("ok"):
        ep["verified_at"] = ep["checked_at"]
    save(cat, a.dir)
    print(f"기록: {a.host} / {a.id} 인증={AUTH_LABEL.get(a.auth)}, 결과={a.result}")
    return 0


def cmd_export(a):
    cat = load(a.host, a.dir)
    if not cat["endpoints"]:
        print("등록된 엔드포인트가 없습니다.", file=sys.stderr)
        return 1
    print(f"# {cat['host']} 내부 API\n\n갱신: {cat.get('updated_at')}\n")
    for ep in cat["endpoints"]:
        print(f"## {ep['name']} (`{ep['id']}`)\n")
        print(f"- 요청: `{ep['method']} {ep['url']}`")
        print(f"- 효과: {EFFECT_LABEL.get(ep['effect'])}, 인증: {AUTH_LABEL.get(ep['auth'])}")
        if ep.get("query"):
            print("- 쿼리: " + ", ".join(f"`{k}={v}`" for k, v in query_pairs(ep)))
        for line in body_summary(ep.get("body")):
            print(("- 본문: " + line) if not line.startswith("   ") else ("  " + line.strip()))
        r = ep.get("response") or {}
        if r.get("top_keys"):
            print(f"- 응답({r.get('status')}, {r.get('type')}) 최상위 키: " + ", ".join(f"`{k}`" for k in r["top_keys"]))
        print(f"- 마지막 성공: {ep.get('verified_at') or '없음'} / 마지막 확인: {ep.get('checked_at') or '안 함'} {ep.get('verify_result') or ''}")
        if ep.get("note"):
            print(f"- 메모: {ep['note']}")
        print("\n```bash\n" + curl_of(ep) + "\n```\n")
    return 0


def cmd_rm(a):
    cat = load(a.host, a.dir)
    n = len(cat["endpoints"])
    cat["endpoints"] = [e for e in cat["endpoints"] if e["id"] != a.id]
    if len(cat["endpoints"]) == n:
        print("없는 항목입니다.", file=sys.stderr)
        return 1
    save(cat, a.dir)
    print(f"삭제: {a.host} / {a.id}")
    return 0


def main():
    ap = argparse.ArgumentParser(description="사이트별 엔드포인트 카탈로그")
    ap.add_argument("--dir", help="카탈로그 폴더 (기본 ~/.api-scout/catalog). 하위 명령 앞에 쓴다: catalog.py --dir X list")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("add"); s.add_argument("capture"); s.add_argument("--index", type=int, required=True)
    s.add_argument("--name", required=True, help="기능 이름 (예: 리뷰 목록 조회)")
    s.add_argument("--id"); s.add_argument("--note"); s.set_defaults(fn=cmd_add)
    s = sub.add_parser("list"); s.add_argument("host", nargs="?"); s.set_defaults(fn=cmd_list)
    s = sub.add_parser("find"); s.add_argument("keyword"); s.set_defaults(fn=cmd_find)
    s = sub.add_parser("show"); s.add_argument("host"); s.add_argument("id")
    s.add_argument("--curl", action="store_true"); s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_show)
    s = sub.add_parser("verify"); s.add_argument("host"); s.add_argument("id")
    s.add_argument("--capture", help="로그인 없이 안 될 때 이 캡처의 세션으로 다시 확인")
    s.add_argument("--set", action="append", default=[], metavar="KEY=VALUE")
    s.add_argument("--yes-write", action="store_true"); s.set_defaults(fn=cmd_verify)
    s = sub.add_parser("mark"); s.add_argument("host"); s.add_argument("id")
    s.add_argument("--auth", choices=["none", "session"], required=True)
    s.add_argument("--result", required=True); s.set_defaults(fn=cmd_mark)
    s = sub.add_parser("export"); s.add_argument("host"); s.set_defaults(fn=cmd_export)
    s = sub.add_parser("rm"); s.add_argument("host"); s.add_argument("id"); s.set_defaults(fn=cmd_rm)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
