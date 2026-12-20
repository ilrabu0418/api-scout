#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""캡처 파일에서 API 호출을 추려 보여 준다.

    python analyze.py capture.jsonl                  # 엔드포인트별 요약 (통계·광고 호출 제외)
    python analyze.py capture.jsonl --steps          # 동작(클릭·입력)마다 어떤 요청이 나갔는지
    python analyze.py capture.jsonl --grep "화면에 보이는 값"   # 그 값이 들어 있는 요청·응답 찾기
    python analyze.py capture.jsonl --show 12        # 12번 요청 상세 (헤더·본문·응답)
    python analyze.py capture.jsonl --host api.example.com --json

.har (크롬 F12 > Network > Export HAR 포함) 와 browse.py 의 .jsonl 을 모두 읽는다.
"""
import argparse
import json
import sys
from collections import OrderedDict
from urllib.parse import urlsplit, parse_qsl

from lib import (load_entries, is_api, is_noise, endpoint_key, entry_effect, describe_body,
                 body_summary, resp_ct, resp_text, json_or_none, top_keys, find_paths,
                 headers_dict, req_body_bytes, mask, mask_obj, mask_url, is_secret, SECRET_HEADER)

EFFECT = {"write": "쓰기 의심", "unknown": "읽기/쓰기 판정 불명", "read": "읽기"}


def pick(entries, a):
    """(index, entry) 목록. API 만, 필터 적용."""
    out = []
    for i, e in enumerate(entries):
        if not is_api(e):
            continue
        if is_noise(e) and not a.all:
            continue
        url = e["request"].get("url", "")
        if a.host and a.host.lower() not in urlsplit(url).netloc.lower():
            continue
        if a.step and a.step.lower() not in str(e.get("_step", "")).lower():
            continue
        out.append((i, e))
    return out


def line(i, e):
    req, res = e["request"], e.get("response") or {}
    eff = entry_effect(e)
    tag = "" if eff == "read" else f" [{EFFECT[eff]}]"
    size = (res.get("content") or {}).get("size") or 0
    return f"[{i}] {req.get('method', ''):6} {res.get('status', 0)} {size:>8,}B  {mask_url(req.get('url', ''))[:130]}{tag}"


def summary(entries, a):
    rows = pick(entries, a)
    groups = OrderedDict()
    for i, e in rows:
        req, res = e["request"], e.get("response") or {}
        g = groups.setdefault(endpoint_key(e), {
            "methods": set(), "statuses": set(), "count": 0, "indexes": [], "query": set(),
            "resp_keys": [], "types": set(), "body": None, "effect": "read", "steps": [], "example": ""})
        g["methods"].add(req.get("method", "").upper())
        g["statuses"].add(res.get("status", 0))
        g["count"] += 1
        g["indexes"].append(i)
        eff = entry_effect(e)
        if eff == "write" or (eff == "unknown" and g["effect"] == "read"):
            g["effect"] = eff
        ct = resp_ct(e).split(";")[0]
        if ct:
            g["types"].add(ct)
        g["query"].update(k for k, _ in parse_qsl(urlsplit(req.get("url", "")).query))
        if not g["resp_keys"]:
            g["resp_keys"] = top_keys(json_or_none(resp_text(e)))
        if g["body"] is None:
            g["body"] = describe_body(req)
        st = e.get("_step")
        if st and st not in g["steps"]:
            g["steps"].append(st)
        g["example"] = g["example"] or req.get("url", "")
    hidden = sum(1 for e in entries if is_api(e) and is_noise(e)) if not a.all else 0
    if a.json:
        print(json.dumps({"total_requests": len(entries), "api_requests": len(rows), "endpoints": [{
            "endpoint": k, "methods": sorted(g["methods"]), "statuses": sorted(g["statuses"]),
            "count": g["count"], "indexes": g["indexes"][:10], "effect": g["effect"],
            "content_types": sorted(g["types"]), "query_keys": sorted(g["query"]),
            "response_top_keys": g["resp_keys"], "request_body": body_summary(g["body"]),
            "steps": g["steps"][:5], "example": mask_url(g["example"])} for k, g in groups.items()]},
            ensure_ascii=False, indent=2))
        return
    print(f"전체 요청 {len(entries)}개, API 호출 {len(rows)}개, 엔드포인트 {len(groups)}개"
          + (f" (통계·광고 호출 {hidden}개는 숨김, --all 로 표시)" if hidden else "") + "\n")
    for k, g in sorted(groups.items(), key=lambda kv: (kv[1]["effect"] == "read", -kv[1]["count"])):
        tag = "" if g["effect"] == "read" else f"   [{EFFECT[g['effect']]}]"
        print(f"{'/'.join(sorted(g['methods']))}  {k}{tag}")
        print(f"    요청 번호 {g['indexes'][:6]}{' …' if len(g['indexes']) > 6 else ''} | {g['count']}회 | "
              f"상태 {sorted(g['statuses'])} | {', '.join(sorted(g['types'])) or '-'}")
        if g["steps"]:
            print("    발생한 동작: " + " / ".join(g["steps"][:3]))
        if g["query"]:
            print("    쿼리: " + ", ".join(sorted(g["query"])[:20]))
        for n, bl in enumerate(body_summary(g["body"])):
            print(("    본문: " + bl) if n == 0 else ("    " + bl))
        if g["resp_keys"]:
            print("    응답 최상위 키: " + ", ".join(g["resp_keys"][:15]))
        print()


def steps(entries, a):
    rows = pick(entries, a)
    cur = object()
    for i, e in rows:
        st = e.get("_step") or "(동작 표시 없음)"
        if st != cur:
            print(f"\n== {st}")
            cur = st
        print("  " + line(i, e))
    if not rows:
        print("API 호출이 없습니다.")


def grep(entries, a):
    needle = a.grep.lower()
    # 숫자는 화면 표기(3,762)와 데이터 표기(3762)가 다를 수 있어 두 형태를 모두 찾는다
    alts = {needle}
    bare = needle.replace(",", "")
    if bare.isdigit():
        alts.add(bare)
        alts.add(f"{int(bare):,}")
    alts = sorted(alts)

    def has(text):
        return next((x for x in alts if x in text), None)
    n = 0
    for i, e in enumerate(entries):
        req = e.get("request") or {}
        if not req.get("url", "").startswith("http"):
            continue
        where = []
        if has(req.get("url", "").lower()):
            where.append("주소")
        rb = req_body_bytes(req).decode("utf-8", "replace")
        if has(rb.lower()):
            where.append("요청 본문")
        if any(has(str(v).lower()) for v in headers_dict(req).values()):
            where.append("요청 헤더")
        text = resp_text(e)
        paths = []
        hit = has(text.lower()) if text else None
        if hit:
            where.append("응답 본문" if is_api(e) else "응답 본문(HTML 문서 등, API 아님)")
            obj = json_or_none(text)
            if obj is not None:
                paths = find_paths(obj, hit)
        if not where:
            continue
        n += 1
        print(line(i, e))
        print(f"      위치: {', '.join(where)}" + (f" | 동작: {e['_step']}" if e.get("_step") else ""))
        for p in paths[:5]:
            print(f"      {p}")
        if hit and not paths:
            pos = text.lower().find(hit)
            print("      …" + text[max(0, pos - 60):pos + 100].replace("\n", " ") + "…")
    if not n:
        print(f"'{a.grep}' 가 들어 있는 요청이 없습니다. 값이 HTML 에 직접 들어 있거나(서버 렌더링), "
              "응답이 압축·암호화됐거나, 캡처 전에 이미 받아 둔 데이터일 수 있습니다. 새로고침한 뒤 다시 캡처해 보세요.")


def show(entries, a):
    if not 0 <= a.show < len(entries):
        print(f"요청 번호는 0~{len(entries) - 1} 사이여야 합니다.", file=sys.stderr)
        return 2
    e = entries[a.show]
    req, res = e["request"], e.get("response") or {}
    print(f"[{a.show}] {req.get('method')} {req.get('url') if a.secrets else req.get('url', '').split('?')[0]}")
    print(f"효과: {EFFECT[entry_effect(e)]} | 동작: {e.get('_step') or '-'} | 종류: {e.get('_resourceType') or '-'} "
          f"| 시각: {e.get('startedDateTime') or '-'}")
    q = parse_qsl(urlsplit(req.get("url", "")).query, keep_blank_values=True)
    if q:
        print("\n쿼리:")
        for k, v in q:
            print(f"  {k} = {mask(v) if is_secret(k, v) and not a.secrets else v[:200]}")
    print("\n요청 헤더:" + ("" if a.secrets else "  (비밀값은 가림, --secrets 로 표시)"))
    for k, v in headers_dict(req).items():
        if k.lower() == "cookie" and not a.secrets:
            names = [c.split("=", 1)[0].strip() for c in v.split(";")]
            print(f"  cookie = <{len(names)}개: {', '.join(names[:20])}>")
        elif SECRET_HEADER.search(k) and not a.secrets:
            print(f"  {k} = {mask(v)}")
        else:
            print(f"  {k} = {v[:300]}")
    desc = describe_body(req)
    if desc:
        print("\n요청 본문:")
        for bl in body_summary(desc):
            print("  " + bl)
        if desc["kind"] == "json":
            val = desc["value"] if a.secrets else mask_obj(desc["value"])
            print(json.dumps(val, ensure_ascii=False, indent=1)[:a.max])
        elif desc["kind"] == "form":
            for k, v in desc["fields"].items():
                print(f"  {k} = {mask(v) if is_secret(k, v) and not a.secrets else v[:300]}")
    print(f"\n응답: {res.get('status')} {resp_ct(e)}")
    for k, v in headers_dict(res).items():
        if k.lower() in ("set-cookie", "location", "content-type", "retry-after", "www-authenticate"):
            print(f"  {k} = {mask(v) if k.lower() == 'set-cookie' and not a.secrets else v[:300]}")
    text = resp_text(e)
    if text:
        obj = json_or_none(text)
        out = json.dumps(obj, ensure_ascii=False, indent=1) if obj is not None else text
        print("\n응답 본문" + (f" (앞 {a.max:,}자)" if len(out) > a.max else "") + ":")
        print(out[:a.max])
    else:
        print("\n응답 본문은 기록되지 않았습니다(바이너리이거나 크기 제한 초과).")
    return 0


def main():
    ap = argparse.ArgumentParser(description="캡처 파일에서 API 호출을 추린다.")
    ap.add_argument("capture")
    ap.add_argument("--steps", action="store_true", help="동작별로 묶어 시간 순서대로 표시")
    ap.add_argument("--grep", metavar="TEXT", help="이 글자가 들어 있는 요청·응답 찾기")
    ap.add_argument("--show", type=int, metavar="N", help="N번 요청 상세")
    ap.add_argument("--host", help="이 호스트만")
    ap.add_argument("--step", help="동작 이름에 이 글자가 들어 있는 것만")
    ap.add_argument("--all", action="store_true", help="통계·광고 호출도 포함")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--secrets", action="store_true", help="--show 에서 쿠키·토큰 값을 그대로 표시")
    ap.add_argument("--max", type=int, default=4000, help="--show 본문 출력 글자 수")
    a = ap.parse_args()
    entries = load_entries(a.capture)
    if a.show is not None:
        return show(entries, a)
    if a.grep:
        return grep(entries, a)
    if a.steps:
        return steps(entries, a)
    return summary(entries, a)


if __name__ == "__main__":
    sys.exit(main() or 0)
