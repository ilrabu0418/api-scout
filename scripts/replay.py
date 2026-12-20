#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""캡처한 요청 하나를 그대로 다시 보내서, 브라우저 없이도 호출되는지 확인한다.

    python replay.py capture.jsonl --list                 # 다시 보낼 수 있는 요청 목록
    python replay.py capture.jsonl --index 12             # 12번 요청을 캡처 당시 그대로 재전송
    python replay.py capture.jsonl --index 12 --no-auth   # 쿠키·인증 헤더를 빼고 재전송(로그인 필요 여부 확인)
    python replay.py capture.jsonl --index 12 --set page=2 --save out.json

읽기로 판정된 요청만 바로 보낸다. 쓰기 의심·판정 불명 요청은 --yes-write 가 있어야 보낸다.
"""
import argparse
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

import defend
from lib import (load_entries, is_api, is_noise, entry_effect, headers_dict, req_body_bytes,
                 request_effect, mask_url, SECRET_HEADER)

HOP = {"host", "content-length", "connection", "keep-alive", "proxy-authenticate",
       "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "accept-encoding"}
IMPERSONATE = ["chrome", "safari", "firefox"]


def clean_headers(h, no_auth=False):
    out = {}
    for k, v in h.items():
        lk = k.lower()
        if lk in HOP or lk.startswith(":"):
            continue
        if no_auth and SECRET_HEADER.search(lk):
            continue
        out[k] = v
    return out


def fire(method, url, headers, body=None, timeout=30, retry=True):
    """(status, 응답헤더 dict, 본문 bytes, 사용한 전송 방식).

    retry=True 면 차단 응답일 때 TLS 지문을 바꿔 다시 보낸다. 읽기가 아닌 요청은 retry=False 로
    한 번만 보낸다(시간 초과 뒤 다시 보내면 등록·결제가 두 번 될 수 있다)."""
    try:
        from curl_cffi import requests as creq
    except ImportError:
        creq = None
    if creq is None:
        # curl_cffi 가 없으면 표준 라이브러리로 보낸다. TLS 지문이 파이썬이라 봇 차단에 걸리기 쉽다.
        rq = urllib.request.Request(url, data=body or None, headers=headers, method=method)
        try:
            with urllib.request.urlopen(rq, timeout=timeout) as r:
                return r.status, dict(r.headers.items()), r.read(), "urllib"
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers.items()), e.read(), "urllib"
        except Exception as ex:
            return 0, {}, str(ex).encode("utf-8"), "urllib:error"
    last = None
    # 캡처 당시의 User-Agent 와 TLS 지문이 어긋나지 않게, 위장할 때는 UA 계열 헤더를 뺀다
    h2 = {k: v for k, v in headers.items()
          if not k.lower().startswith("sec-ch-ua") and k.lower() != "user-agent"}
    for imp in (IMPERSONATE if retry else IMPERSONATE[:1]):
        try:
            r = creq.request(method, url, headers=h2, data=body or None, impersonate=imp,
                             timeout=timeout, allow_redirects=True)
        except Exception as ex:
            last = last or (0, {}, str(ex).encode("utf-8"), f"curl_cffi:{imp}:error")
            continue
        content = r.content or b""
        last = (r.status_code, dict(r.headers.items()), content, f"curl_cffi:{imp}")
        cls, _ = defend.classify(r.status_code, dict(r.headers.items()),
                                 content[:32768].decode("utf-8", "replace"))
        if cls == defend.RATE_LIMIT or not defend.is_challenge(cls):
            break   # 속도 제한에는 지문을 바꿔 다시 두드리지 않는다
    return last


def judge(status, headers, content, method="GET"):
    """(ok, 설명)"""
    cls, why = defend.classify(status, headers, content[:32768].decode("utf-8", "replace"))
    if cls != defend.NONE:
        return False, f"차단({cls}: {why}). {defend.remedy(cls)}"
    if status == 0:
        return False, "연결 실패: " + content[:200].decode("utf-8", "replace")
    if status in (401, 403):
        return False, f"상태 {status}: 인증이 필요하거나 권한이 없습니다."
    if status >= 400:
        return False, f"상태 {status}"
    if not content.strip():
        if status == 204 or method.upper() not in ("GET", "HEAD"):
            return True, f"상태 {status}, 본문 없음(정상)"
        return False, "상태는 정상이지만 본문이 비어 있습니다."
    return True, f"상태 {status}, {len(content):,}B"


def set_query(url, pairs):
    if not pairs:
        return url
    u = urlsplit(url)
    q = dict(parse_qsl(u.query, keep_blank_values=True))
    for p in pairs:
        k, _, v = p.partition("=")
        q[k] = v
    return urlunsplit((u.scheme, u.netloc, u.path, urlencode(q), u.fragment))


def main():
    ap = argparse.ArgumentParser(description="캡처한 요청을 다시 보내 검증한다.")
    ap.add_argument("capture")
    ap.add_argument("--list", action="store_true", help="다시 보낼 수 있는 API 요청 목록")
    ap.add_argument("--all", action="store_true", help="--list 에 통계·광고 호출도 포함")
    ap.add_argument("--index", type=int, help="캡처 파일 안의 요청 번호")
    ap.add_argument("--url", help="URL 에 이 글자가 들어 있는 요청 (하나만 맞아야 한다)")
    ap.add_argument("--no-auth", action="store_true", help="쿠키·인증 헤더를 빼고 보낸다")
    ap.add_argument("--set", action="append", default=[], metavar="KEY=VALUE",
                    help="쿼리 파라미터를 바꿔서 보낸다 (여러 번 가능)")
    ap.add_argument("--save", help="응답 본문을 이 파일에 저장")
    ap.add_argument("--yes-write", action="store_true",
                    help="쓰기 의심·판정 불명 요청을 보낸다. 사용자 승인을 받은 뒤에만 쓴다.")
    a = ap.parse_args()

    entries = load_entries(a.capture)
    if a.list:
        for i, e in enumerate(entries):
            if not is_api(e) or (is_noise(e) and not a.all):
                continue
            req, eff = e["request"], entry_effect(e)
            tag = {"write": " [쓰기 의심]", "unknown": " [판정 불명]"}.get(eff, "")
            print(f"[{i}] {req.get('method', ''):6} {(e.get('response') or {}).get('status', 0)}  "
                  f"{mask_url(req.get('url', ''))[:120]}{tag}")
        return 0

    if a.index is not None:
        if not 0 <= a.index < len(entries):
            print(f"요청 번호는 0~{len(entries) - 1} 사이여야 합니다.", file=sys.stderr)
            return 2
        target = entries[a.index]
    elif a.url:
        hits = [(i, e) for i, e in enumerate(entries)
                if a.url.lower() in e["request"].get("url", "").lower() and is_api(e)]
        if len(hits) != 1:
            print(f"{len(hits)}개가 맞습니다. --index 로 하나를 고르세요.", file=sys.stderr)
            for i, e in hits[:30]:
                print(f"  [{i}] {e['request'].get('method')} {mask_url(e['request'].get('url', ''))[:110]}", file=sys.stderr)
            return 2
        target = hits[0][1]
    else:
        ap.error("--list, --index, --url 중 하나가 필요합니다.")

    req = target["request"]
    method, url = req.get("method", "GET").upper(), set_query(req.get("url", ""), a.set)
    headers = clean_headers(headers_dict(req), no_auth=a.no_auth)
    body = req_body_bytes(req)
    # 판정은 --set 으로 값을 바꾼 뒤의 요청으로 한다 (action=delete 같은 값이 끼어들 수 있다)
    eff = entry_effect(target)
    eff2 = request_effect(method, url, headers, body)
    if "write" in (eff, eff2):
        eff = "write"
    elif "unknown" in (eff, eff2):
        eff = "unknown"
    if eff != "read" and not a.yes_write:
        print(f"보내지 않았습니다. 이 요청은 {'쓰기 의심' if eff == 'write' else '읽기/쓰기 판정 불명'}입니다: {method} {mask_url(url)}\n"
              "다시 보내면 실제 계정의 데이터가 생기거나 바뀌거나 지워질 수 있습니다.\n"
              "사용자에게 확인을 받은 뒤 --yes-write 를 붙여 실행하세요.", file=sys.stderr)
        return 3

    has_cookie = any(k.lower() == "cookie" for k in headers)
    print(f"재전송: {method} {mask_url(url)}")
    print(f"  헤더 {len(headers)}개, 쿠키 {'포함' if has_cookie else '없음'}, 본문 {len(body):,}B, "
          f"캡처 당시 상태 {(target.get('response') or {}).get('status', 0)}")
    status, rh, content, via = fire(method, url, headers, body, retry=(eff == "read"))
    ok, why = judge(status, rh, content, method)
    print(f"  [{via}] {why}")
    if a.save:
        with open(a.save, "wb") as f:
            f.write(content)
        print(f"응답 저장: {a.save} ({len(content):,}B)")
    else:
        print("--- 응답 앞부분 ---")
        print(content[:800].decode("utf-8", "replace"))
    print("\n결과: " + ("재호출 성공" if ok else "재호출 실패"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
