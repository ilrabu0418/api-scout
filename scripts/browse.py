#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""브라우저를 띄워 둔 채로 명령을 하나씩 보내 조작하고, 그동안의 네트워크 요청을 전부 기록한다.

    python browse.py serve --out work/capture [--profile 이름] [--url https://...]   # 백그라운드로 실행
    python browse.py do goto --url https://example.com
    python browse.py do shot                      # 스크린샷 파일 경로를 돌려준다
    python browse.py do probe                     # 누를 수 있는 요소 목록 (셀렉터, 좌표)
    python browse.py do click --sel "text=검색"
    python browse.py do net                       # 방금 동작에서 나간 API 요청
    python browse.py do stop                      # 종료하고 .har 저장

기록 파일:
    <out>.jsonl   요청이 끝날 때마다 한 줄 (브라우저가 갑자기 닫혀도 여기까지는 남는다)
    <out>.har     종료할 때 .jsonl 로 만든 HAR 1.2

열린 창은 사람이 직접 조작해도 된다. 로그인·2차 인증처럼 사람이 해야 하는 일은 그렇게 한다.
"""
import argparse
import base64
import datetime
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from queue import Empty, Queue
from urllib.parse import urlsplit, parse_qsl

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chrome  # noqa: E402
import lib  # noqa: E402

DEFAULT_PORT = 8765
WINDOW = "1440,900"
MAX_TEXT = 2_000_000       # 응답 본문 기록 상한(글자)
MAX_POST = 5_000_000       # 요청 본문 기록 상한(바이트)

# 누르면 실제 데이터가 생기거나 바뀌거나 지워질 수 있는 버튼 문구
RISKY = re.compile(
    r"(등록|저장|삭제|제거|결제|구매|주문하기|발행|게시|전송|보내기|제출|신청|탈퇴|해지|"
    r"승인|로그아웃|업로드|수정\s*완료|작성\s*완료|적용하기|추가하기|변경하기|예약하기|취소하기|"
    r"\b(delete|remove|submit|save|publish|send|pay|purchase|checkout|buy now|place order|"
    r"upload|sign\s?out|log\s?out|unsubscribe|deactivate|confirm|apply|post|create|update)\b)", re.I)
UNREADABLE = "\x00unreadable"     # 글자를 읽을 수 없는 곳(iframe 안 등)



def server_file(port):
    d = os.path.join(chrome.home(), "servers")
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, f"{port}.json")


# ------------------------------------------------------------------ 제어 서버
class Bridge:
    """HTTP 스레드와 브라우저를 쥔 메인 스레드 사이의 명령 큐."""

    def __init__(self):
        self.q = Queue()
        self.results = {}
        self.lock = threading.Lock()
        self.seq = 0

    def submit(self, cmd, timeout=300):
        with self.lock:
            self.seq += 1
            cid = self.seq
        ev = threading.Event()
        self.results[cid] = [ev, None]
        self.q.put((cid, cmd))
        if not ev.wait(timeout):
            return {"ok": False, "error": "시간 초과"}
        return self.results.pop(cid)[1]

    def resolve(self, cid, value):
        slot = self.results.get(cid)
        if slot:
            slot[1] = value
            slot[0].set()


def make_handler(bridge, token):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            # 토큰 헤더가 없으면 거부한다. 브라우저 안의 웹페이지가 127.0.0.1 로 명령을 보내는 것을 막는다.
            if self.headers.get("X-Scout-Token") != token:
                self.send_response(403)
                self.end_headers()
                return
            n = int(self.headers.get("Content-Length", 0))
            try:
                cmd = json.loads(self.rfile.read(n) or b"{}")
                res = bridge.submit(cmd)
            except Exception as e:
                res = {"ok": False, "error": str(e)}
            body = json.dumps(res, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return H


# ------------------------------------------------------------------ 기록
class Recorder:
    def __init__(self, path):
        self.path = path
        self.count = 0
        self.step_n = 0
        self.step = "0 시작"
        self.mark = ""           # mark 로 붙인 구간 이름. 뒤따르는 동작 이름에 함께 적힌다
        self.started = {}        # request → 요청이 출발할 때의 동작 이름
        self.rows = []           # net 명령용 요약
        self.pending = {}        # (method, url) → [(cdp 세션, requestId)]  본문이 있는 요청
        open(path, "a", encoding="utf-8").close()
        with open(path, "r", encoding="utf-8") as f:
            self.count = sum(1 for _ in f)

    def next_step(self, label):
        self.step_n += 1
        self.step = (f"{self.step_n} {label}"[:110] + (f" <{self.mark}>" if self.mark else ""))[:160]
        return self.step

    def on_request(self, req):
        self.started[req] = self.step

    def watch_bodies(self, page):
        """파일이 든 multipart 본문은 playwright 가 돌려주지 않는다. 크롬에서 직접 받으려고 requestId 를 모아 둔다."""
        try:
            cdp = page.context.new_cdp_session(page)
            cdp.send("Network.enable")
        except Exception:
            return

        def on_sent(ev):
            r = ev.get("request") or {}
            if r.get("hasPostData"):
                self.pending.setdefault((r.get("method"), r.get("url", "").split("#")[0]), []).append(
                    (cdp, ev.get("requestId")))
        cdp.on("Network.requestWillBeSent", on_sent)

    def cdp_body(self, req):
        q = self.pending.get((req.method, req.url.split("#")[0])) or []
        if not q:
            return None
        cdp, rid = q.pop(0)
        try:
            data = cdp.send("Network.getRequestPostData", {"requestId": rid}).get("postData")
            return data.encode("utf-8", "surrogateescape") if data else None
        except Exception:
            return None

    def on_done(self, req):
        step = self.started.pop(req, self.step)
        url = req.url
        if not url.startswith("http"):
            return
        try:
            entry = self.build(req, step)
        except Exception as e:
            entry = {"request": {"method": req.method, "url": url, "headers": []},
                     "response": {"status": 0, "headers": [], "content": {}},
                     "_step": step, "_error": f"{type(e).__name__}: {e}"}
        idx = self.count
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        self.count += 1
        is_doc = req.resource_type == "document"
        if lib.is_api(entry) or is_doc:
            self.rows.append({"i": idx, "step_n": int(step.split(" ", 1)[0]), "step": step,
                              "method": req.method,
                              "status": entry["response"].get("status", 0),
                              "size": (entry["response"].get("content") or {}).get("size", 0),
                              "url": lib.mask_url(url), "effect": lib.entry_effect(entry), "doc": is_doc and not lib.is_api(entry),
                              "noise": lib.is_noise(entry)})

    def build(self, req, step):
        try:
            rh = req.all_headers()
        except Exception:
            rh = req.headers
        post = None
        if req.method not in ("GET", "HEAD"):
            try:
                buf = req.post_data_buffer
            except Exception:
                buf = None
            from_cdp = self.cdp_body(req)       # 대기열을 비우려고 항상 꺼낸다
            if not buf:
                buf = from_cdp
            if buf:
                ct = rh.get("content-type", "")
                post = {"mimeType": ct, "_size": len(buf)}
                if len(buf) <= MAX_POST:
                    try:
                        post["text"] = buf.decode("utf-8")
                    except UnicodeDecodeError:
                        post["text"] = base64.b64encode(buf).decode("ascii")
                        post["encoding"] = "base64"
        status, status_text, resh, content = 0, "", {}, {"size": 0, "mimeType": ""}
        try:
            r = req.response()
        except Exception:
            r = None
        if r:
            status, status_text = r.status, r.status_text
            try:
                resh = r.all_headers()
            except Exception:
                resh = r.headers
            ct = resh.get("content-type", "")
            content["mimeType"] = ct
            try:
                content["size"] = int(resh.get("content-length") or 0)
            except ValueError:
                pass
            if lib.TEXT_CT.search(ct) and not 300 <= status < 400 \
                    and req.resource_type not in ("image", "font", "media", "stylesheet"):
                try:
                    body = r.body()
                    content["size"] = len(body)
                    text = body.decode("utf-8", "replace")
                    content["text"] = text[:MAX_TEXT]
                    if len(text) > MAX_TEXT:
                        content["_truncated"] = True
                except Exception:
                    pass
        t = req.timing or {}
        start = t.get("startTime") or time.time() * 1000
        u = urlsplit(req.url)
        try:
            page_url = req.frame.page.url
        except Exception:
            page_url = ""
        return {
            "startedDateTime": datetime.datetime.fromtimestamp(
                start / 1000, datetime.timezone.utc).isoformat(timespec="milliseconds"),
            "time": max(0, t.get("responseEnd") or 0),
            "request": {
                "method": req.method, "url": req.url, "httpVersion": "",
                "headers": [{"name": k, "value": v} for k, v in rh.items()],
                "queryString": [{"name": k, "value": v} for k, v in parse_qsl(u.query, keep_blank_values=True)],
                "cookies": [], "headersSize": -1, "bodySize": (post or {}).get("_size", 0),
                **({"postData": post} if post else {}),
            },
            "response": {
                "status": status, "statusText": status_text, "httpVersion": "",
                "headers": [{"name": k, "value": v} for k, v in resh.items()],
                "cookies": [], "content": content, "redirectURL": resh.get("location", ""),
                "headersSize": -1, "bodySize": content.get("size", 0),
            },
            "cache": {}, "timings": {"send": 0, "wait": max(0, t.get("responseStart") or 0), "receive": 0},
            "_resourceType": req.resource_type, "_step": step, "_page": page_url,
            **({"_failure": req.failure} if req.failure else {}),
        }

    def write_har(self, har_path):
        entries = lib.load_entries(self.path)
        with open(har_path, "w", encoding="utf-8") as f:
            json.dump({"log": {"version": "1.2", "creator": {"name": "api-scout", "version": "1.0"},
                               "entries": entries}}, f, ensure_ascii=False)
        return len(entries)


# ------------------------------------------------------------------ 동작
DIALOGS = []
TARGET = {"page": None}   # tab 명령으로 고른 탭. 새 탭이 열리면 그쪽으로 다시 넘어간다.


def active_page(context, fallback=None):
    """tab 으로 고른 탭, 없으면 가장 나중에 열린 탭·팝업을 대상으로 삼는다."""
    t = TARGET["page"]
    if t is not None and not t.is_closed():
        return t
    pages = [p for p in context.pages if not p.is_closed()]
    return pages[-1] if pages else fallback


def restore_window(p):
    """창이 최소화되면 크롬이 그리기를 멈춰 클릭과 스크린샷이 시간 초과된다. 동작 전에 창을 되돌린다."""
    try:
        cdp = p.context.new_cdp_session(p)
        wid = cdp.send("Browser.getWindowForTarget")["windowId"]
        cdp.send("Browser.setWindowBounds", {"windowId": wid, "bounds": {"windowState": "normal"}})
        cdp.detach()
        p.bring_to_front()
    except Exception:
        pass


PROBE_JS = """
(limit) => {
  const out = [];
  const sel = 'a,button,[role=button],[role=tab],[role=menuitem],[role=link],input,select,textarea,label,[onclick]';
  const all = [];
  const walk = (root) => {
    for (const el of root.querySelectorAll('*')) {
      if (el.matches(sel)) all.push(el);
      if (el.shadowRoot) walk(el.shadowRoot);   // 웹 컴포넌트 안의 입력칸·버튼
    }
  };
  walk(document);
  for (const el of all) {
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) continue;
    if (r.bottom < 0 || r.top > innerHeight || r.right < 0 || r.left > innerWidth) continue;
    const st = getComputedStyle(el);
    if (st.visibility === 'hidden' || st.display === 'none') continue;
    const tag = el.tagName.toLowerCase();
    if (tag === 'input' && el.type === 'hidden') continue;
    out.push({
      tag, type: el.getAttribute('type') || '',
      text: (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.getAttribute('title') || '').trim().replace(/\\s+/g, ' ').slice(0, 50),
      id: el.id || '', name: el.getAttribute('name') || '',
      ph: el.getAttribute('placeholder') || '', aria: el.getAttribute('aria-label') || '',
      own: (el.innerText || '').trim().length > 0,
      x: Math.round(r.x + r.width / 2), y: Math.round(r.y + r.height / 2),
    });
    if (out.length >= limit * 3) break;
  }
  return out;
}
"""


def probe(page, limit=60):
    items = page.evaluate(PROBE_JS, limit)
    seen, out = set(), []
    for it in items:
        key = (it["tag"], it["text"], it["id"], it["name"])
        if key in seen:
            continue
        seen.add(key)
        if it["id"] and re.match(r"^[A-Za-z][\w-]*$", it["id"]):
            s = f"#{it['id']}"
        elif it["name"]:
            s = f"{it['tag']}[name=\"{it['name']}\"]"
        elif it["text"] and it["own"]:
            s = f"text={it['text']}"
        elif it["ph"]:
            s = f"{it['tag']}[placeholder=\"{it['ph']}\"]"
        elif it["aria"]:
            s = f"{it['tag']}[aria-label=\"{it['aria']}\"]"
        elif it["type"]:
            s = f"{it['tag']}[type=\"{it['type']}\"]"
        else:
            continue
        out.append({"selector": s, "tag": it["tag"], "type": it["type"], "text": it["text"],
                    "at": [it["x"], it["y"]], "risky": bool(RISKY.search(it["text"]))})
        if len(out) >= limit:
            break
    return out


TEXT_AT_JS = """
([x, y]) => {
  let el = document.elementFromPoint(x, y);
  while (el && el.shadowRoot) {
    const inner = el.shadowRoot.elementFromPoint(x, y);
    if (!inner || inner === el) break;
    el = inner;
  }
  if (!el) return '';
  if (el.tagName === 'IFRAME' || el.tagName === 'FRAME') return '\u0000unreadable';
  const b = el.closest('button,a,[role=button],[role=menuitem],input,label');
  if (b) return (b.innerText || b.value || b.getAttribute('aria-label') || b.getAttribute('title') || (b.querySelector('img[alt]') || {}).alt || '').trim().slice(0, 80);
  // 버튼이 아닌 곳이면 그 요소에 직접 적힌 짧은 글자만 본다 (큰 영역의 글자 전체를 보면 오판한다)
  const own = [...el.childNodes].filter(n => n.nodeType === 3).map(n => n.textContent).join(' ').trim();
  return own.length <= 40 ? own : '';
}
"""


FORM_JS = """
(sel) => {
  let el = null;
  try { el = sel ? document.querySelector(sel) : null; } catch (e) {}
  el = el || document.activeElement;
  const f = el && el.closest ? el.closest('form') : null;
  if (!f) return null;
  const b = f.querySelector('button[type=submit],input[type=submit],button:not([type])');
  return {method: (f.getAttribute('method') || 'get').toLowerCase(),
          submit: b ? (b.innerText || b.value || b.getAttribute('aria-label') || '').trim().slice(0, 60) : ''};
}
"""

LABEL_JS = """
el => (el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('title')
       || (el.querySelector && (el.querySelector('img[alt]') || {}).alt) || '').trim().slice(0, 80)
"""


def element_label(loc):
    try:
        return loc.evaluate(LABEL_JS, timeout=3000) or ""
    except Exception:
        return ""


def run_action(context, rec, cmd, outdir, opts):
    a = cmd.get("action")
    sel, val = cmd.get("selector"), cmd.get("value")
    p = active_page(context)
    if a == "stop":
        return {"ok": True, "stopping": True}
    if p is None:
        return {"ok": False, "error": "열린 탭이 없습니다. stop 으로 끝내고 다시 띄우세요."}
    if a not in ("pages", "tab", "cookies", "addcookies", "net", "mark", "call", "dialogs"):
        restore_window(p)

    def step(label):
        return rec.next_step(label)

    if a == "dialogs":
        if val not in ("accept", "dismiss"):
            return {"ok": False, "error": "--val accept 또는 dismiss"}
        opts.dialogs = val
        return {"ok": True, "dialogs": val}

    if a == "mark":
        rec.mark = ""
        st = step(val or "표시")
        rec.mark = (val or "")[:40]
        return {"ok": True, "step": st}

    if a == "goto":
        url = val or cmd.get("url") or ""
        if not re.match(r"^(https?|file|about|data):", url):
            if re.match(r"^[a-zA-Z]:[\\/]", url) or url.startswith("/"):
                url = "file:///" + os.path.abspath(url).replace("\\", "/")
            else:
                url = "https://" + url
        st = step(f"goto {url[:80]}")
        r = p.goto(url, wait_until="domcontentloaded", timeout=60000)
        p.wait_for_timeout(int(cmd.get("wait", 2000)))
        res = {"ok": True, "status": r.status if r else None, "url": p.url, "title": p.title(), "step": st}
        if r:
            try:
                import defend
                body = p.content()[:32768] if r.status >= 400 or len(p.content()) < 32768 else ""
                cls, why = defend.classify(r.status, r.headers, body)
                if cls != defend.NONE:
                    res["blocked"] = f"{cls} ({why})"
                    res["hint"] = ("열린 창에서 사람이 한 번 통과하면 같은 프로필로는 계속 열립니다. "
                                   "속도 제한이면 기다렸다가 다시 시도하세요.")
            except Exception:
                pass
        return res

    if a in ("shot", "screenshot"):
        path = os.path.abspath(val or os.path.join(outdir, "shot.png"))
        # scale=css: 화면 배율이 125%·150% 여도 스크린샷 픽셀과 클릭 좌표가 1:1 로 맞는다
        p.screenshot(path=path, full_page=bool(cmd.get("full")), scale="css")
        return {"ok": True, "path": path, "url": p.url, "title": p.title()}

    if a == "probe":
        return {"ok": True, "url": p.url, "elements": probe(p, int(cmd.get("limit", 60)))}

    if a == "click":
        if sel:
            loc = p.locator(sel)
            n = loc.count()
            if n == 0:
                return {"ok": False, "error": f"'{sel}' 에 맞는 요소가 없습니다. probe 로 다시 확인하세요."}
            if n > 1:
                idx = int(cmd.get("index", -1))
                if idx >= 0:
                    loc = loc.nth(idx)
                else:
                    vis = [i for i in range(min(n, 30)) if loc.nth(i).is_visible()]
                    if not vis:
                        return {"ok": False, "matches": n,
                                "error": f"'{sel}' {n}개가 맞지만 모두 보이지 않습니다. --index 나 --at 좌표를 쓰세요."}
                    loc = loc.nth(vis[0])
            else:
                loc = loc.first
            label = element_label(loc)
        else:
            at = cmd.get("at") or [0, 0]
            label = p.evaluate(TEXT_AT_JS, at)
        if label == UNREADABLE and not cmd.get("yes"):
            return {"ok": False, "needs_confirmation": True,
                    "error": "누르지 않았습니다. 이 좌표는 iframe 안이라 무슨 버튼인지 읽을 수 없습니다. shot 으로 확인하고, "
                             "조회 동작이 분명하면 --yes 를 붙이고, 데이터가 바뀌는 버튼이면 사용자 승인을 먼저 받으세요."}
        label = "" if label == UNREADABLE else label
        if RISKY.search(f"{label} {sel or ''}") and not cmd.get("yes"):
            return {"ok": False, "needs_confirmation": True, "text": label,
                    "error": f"누르지 않았습니다. '{label or sel}' 은(는) 실제 데이터가 생기거나 바뀌거나 지워질 수 있는 버튼으로 보입니다. "
                             "사용자에게 무엇이 일어나는지 알리고 승인을 받은 뒤 --yes 를 붙여 다시 실행하세요."}
        st = step(f"click {label or sel or cmd.get('at')}")
        before = len(context.pages)
        if sel:
            loc.click(timeout=int(cmd.get("timeout", 15000)), force=bool(cmd.get("force")))
        else:
            p.mouse.click(*cmd.get("at"))
        p.wait_for_timeout(int(cmd.get("wait", 1500)))
        np = active_page(context, p)
        return {"ok": True, "step": st, "url": np.url, "new_tab": len(context.pages) > before}

    if a in ("fill", "type"):
        loc = p.locator(sel).first
        typ = (loc.get_attribute("type", timeout=10000) or "").lower()
        if typ == "password":
            return {"ok": False, "error": "비밀번호 칸은 채우지 않습니다. 사용자가 열린 창에서 직접 입력해야 합니다."}
        st = step(f"{a} {sel}")
        if a == "fill":
            loc.fill(val or "", timeout=15000)
        else:
            # 글자를 하나씩 친다. 자동완성처럼 키 입력마다 요청을 보내는 칸에 쓴다.
            loc.click(timeout=15000)
            loc.press_sequentially(val or "", delay=80)
        p.wait_for_timeout(int(cmd.get("wait", 1200)))
        return {"ok": True, "step": st}

    if a == "press":
        if (val or "Enter").lower() in ("enter", "numpadenter") and not cmd.get("yes"):
            info = p.evaluate(FORM_JS, sel)
            if info and (info["method"] == "post" or RISKY.search(info["submit"])):
                return {"ok": False, "needs_confirmation": True, "form": info,
                        "error": "누르지 않았습니다. Enter 가 이 폼을 제출합니다"
                                 f"(method={info['method']}, 버튼='{info['submit']}'). 검색처럼 조회가 분명하면 --yes 를 붙이고, "
                                 "데이터가 바뀌는 폼이면 사용자 승인을 먼저 받으세요."}
        st = step(f"press {val or 'Enter'}")
        if sel:
            p.press(sel, val or "Enter")
        else:
            p.keyboard.press(val or "Enter")
        p.wait_for_timeout(int(cmd.get("wait", 1500)))
        return {"ok": True, "step": st, "url": active_page(context, p).url}

    if a in ("upload", "pick") and not cmd.get("yes"):
        return {"ok": False, "needs_confirmation": True,
                "error": "올리지 않았습니다. 파일을 넣으면 곧바로 서버에 올라가는 화면이 많습니다. "
                         "어떤 파일이 어디에 올라가는지 사용자에게 알리고 승인을 받은 뒤 --yes 를 붙이세요."}

    if a == "upload":
        files = val if isinstance(val, list) else [f for f in (val or "").split(";") if f]
        st = step(f"upload {sel}")
        p.set_input_files(sel, files, timeout=20000)
        p.wait_for_timeout(int(cmd.get("wait", 2000)))
        return {"ok": True, "step": st, "files": files}

    if a == "pick":
        # 버튼을 눌러야 파일 선택 창이 뜨는 화면. sel = 누를 버튼, val = 파일 경로(";" 로 여러 개)
        files = val if isinstance(val, list) else [f for f in (val or "").split(";") if f]
        st = step(f"pick {sel}")
        with p.expect_file_chooser(timeout=15000) as fc:
            p.locator(sel).first.click(timeout=15000, force=bool(cmd.get("force")))
        fc.value.set_files(files)
        p.wait_for_timeout(int(cmd.get("wait", 3000)))
        return {"ok": True, "step": st, "files": files}

    if a == "scroll":
        p.mouse.wheel(0, int(val or 1200))
        p.wait_for_timeout(int(cmd.get("wait", 1200)))
        return {"ok": True, "url": p.url}

    if a == "wait":
        end = time.time() + float(val or 2)
        while time.time() < end:
            p.wait_for_timeout(200)
        return {"ok": True, "url": active_page(context, p).url, "requests": rec.count}

    if a == "text":
        t = p.locator(sel).first.inner_text(timeout=10000) if sel else p.inner_text("body")
        n = int(cmd.get("limit", 6000))
        return {"ok": True, "url": p.url, "length": len(t), "text": t[:n]}

    if a == "html":
        h = p.locator(sel).first.inner_html(timeout=10000) if sel else p.content()
        return {"ok": True, "length": len(h), "html": h[:int(cmd.get("limit", 8000))]}

    if a == "eval":
        src = val or "null"
        out = p.evaluate(f"async () => {{ {src} }}" if ("return" in src or ";" in src) else src)
        try:
            return {"ok": True, "result": json.loads(json.dumps(out, ensure_ascii=False))}
        except Exception:
            return {"ok": True, "result": str(out)[:20000]}

    if a == "pages":
        return {"ok": True, "pages": [{"index": i, "url": x.url, "title": x.title(), "current": x is p}
                                      for i, x in enumerate(context.pages) if not x.is_closed()]}

    if a == "tab":
        # 조작할 탭을 바꾼다. 번호는 pages 가 알려 준다. --val close 는 지금 탭을 닫는다.
        if val == "close":
            p.close()
            TARGET["page"] = None
            np = active_page(context)
            return {"ok": True, "url": np.url if np else None}
        pages = context.pages
        i = int(cmd.get("index", len(pages) - 1))
        if not 0 <= i < len(pages) or pages[i].is_closed():
            return {"ok": False, "error": f"탭 번호는 0~{len(pages) - 1} 입니다. pages 로 확인하세요."}
        TARGET["page"] = pages[i]
        pages[i].bring_to_front()
        return {"ok": True, "url": pages[i].url}

    if a == "cookies":
        # 이름만 돌려준다. 로그인됐는지 확인하는 용도다.
        return {"ok": True, "names": sorted({c["name"] for c in context.cookies(val or None)})}

    if a == "addcookies":
        # 이미 로그인된 세션의 쿠키를 메모리로만 넣는다. 프로필 없이 띄웠다면 종료할 때 함께 사라진다.
        out = []
        for c in cmd.get("cookies") or []:
            d = {k: c[k] for k in ("name", "value", "domain", "path") if k in c}
            if "name" not in d or "domain" not in d:
                continue
            d.setdefault("path", "/")
            exp = c.get("expires") or c.get("expirationDate") or -1
            if exp and exp > 0:
                d["expires"] = exp
            for k in ("httpOnly", "secure"):
                if k in c:
                    d[k] = bool(c[k])
            if c.get("sameSite") in ("Strict", "Lax", "None"):
                d["sameSite"] = c["sameSite"]
            out.append(d)
        context.add_cookies(out)
        return {"ok": True, "added": len(out), "domains": sorted({d["domain"] for d in out})[:20]}

    if a == "net":
        since = cmd.get("since")
        if since in (None, ""):
            since = rec.step_n
        rows = [r for r in rec.rows if (cmd.get("all") or not r["noise"])
                and (since == "all" or r["step_n"] >= int(since))]
        return {"ok": True, "step": rec.step, "total_recorded": rec.count, "requests": rows[-200:]}

    if a == "call":
        return call(context, cmd, p)

    return {"ok": False, "error": f"없는 동작입니다: {a}"}


def call(context, cmd, page=None):
    """로그인된 브라우저의 쿠키로 요청을 한 번 보낸다. 페이지를 거치지 않아 CORS 제약이 없다.
    cmd["in_page"] 이면 열린 탭 안에서 fetch 한다(같은 호스트만)."""
    val = cmd.get("value") or ""
    sets = cmd.get("set") or []
    if "#" in val and not val.startswith("http"):
        import catalog
        host, _, eid = val.partition("#")
        ep = catalog.get(host, eid, cmd.get("dir"))
        if not ep:
            return {"ok": False, "error": f"카탈로그에 {host} / {eid} 가 없습니다."}
        method, url, headers, raw, missing, dropped = catalog.build_request(ep, sets)
        if catalog.final_effect(ep, method, url, headers, raw) != "read" and not cmd.get("yes"):
            return {"ok": False, "needs_confirmation": True,
                    "error": "보내지 않았습니다. 읽기로 확인되지 않은 요청입니다. 사용자 승인 뒤 --yes 를 붙이세요."}
        if missing:
            return {"ok": False, "error": "비밀값이 비어 있습니다: " + ", ".join(missing) +
                                          ". --set 으로 채우세요 (쿼리 k=v, 헤더 h:k=v, 본문 b:k=v)."}
    else:
        method, url, headers, raw, dropped = (cmd.get("method") or "GET").upper(), val or cmd.get("url"), {}, b"", []
        if not url:
            return {"ok": False, "error": "--val 에 '호스트#id' 또는 URL 이 필요합니다."}
        if (method != "GET" or lib.request_effect(method, url, {}, b"") != "read") and not cmd.get("yes"):
            return {"ok": False, "needs_confirmation": True,
                    "error": "보내지 않았습니다. 읽기로 확인되지 않은 요청입니다. 사용자 승인 뒤 --yes 를 붙이세요."}
    if cmd.get("in_page"):
        # 열려 있는 탭 안에서 fetch 한다. 봇 차단(Akamai 등)이 페이지 밖 요청을 403 으로 막는 사이트용.
        # 같은 호스트의 페이지가 열려 있어야 하고, cookie·user-agent 같은 헤더는 브라우저가 정한 값이 나간다.
        if page is None:
            return {"ok": False, "error": "열린 탭이 없습니다."}
        try:
            out = page.evaluate(
                """async ([url, method, headers, body]) => {
                    const r = await fetch(url, {method, headers, body: body == null ? undefined : body,
                                                credentials: 'include'});
                    return {status: r.status, type: r.headers.get('content-type') || '', text: await r.text()};
                }""",
                [url, method, headers or {}, raw.decode("utf-8", "replace") if raw else None])
        except Exception as e:
            return {"ok": False, "error": "탭 안 fetch 실패(다른 호스트면 먼저 그 호스트의 페이지로 goto): "
                                          + str(e)[:200]}
        status, ctype, text = out["status"], out["type"], out["text"]
        body = text.encode("utf-8")
    else:
        r = context.request.fetch(url, method=method, headers=headers or None, data=raw or None,
                                  timeout=30000, fail_on_status_code=False)
        status, ctype = r.status, r.headers.get("content-type", "")
        body = r.body()
        text = body.decode("utf-8", "replace")
    obj = lib.json_or_none(text)
    res = {"ok": status < 400, "status": status, "type": ctype,
           "size": len(body), "top_keys": lib.top_keys(obj), "preview": text[:int(cmd.get("limit", 1500))]}
    if status == 403 and not cmd.get("in_page"):
        res["hint"] = "브라우저 화면에서는 되는 요청이면 --in-page 를 붙여 탭 안에서 보내 보세요."
    if dropped:
        res["omitted_secret_headers"] = dropped
    if cmd.get("save"):
        with open(cmd["save"], "wb") as f:
            f.write(body)
        res["saved"] = os.path.abspath(cmd["save"])
    return res


# ------------------------------------------------------------------ serve
def serve(args):
    out = os.path.abspath(args.out)
    outdir = os.path.dirname(out) or "."
    os.makedirs(outdir, exist_ok=True)
    jsonl, har = out + ".jsonl", out + ".har"
    rec = Recorder(jsonl)
    bridge = Bridge()
    token = secrets.token_hex(16)
    probe_sock = socket.socket()
    probe_sock.settimeout(1)
    in_use = probe_sock.connect_ex(("127.0.0.1", args.port)) == 0
    probe_sock.close()
    if in_use:
        print(f"포트 {args.port} 를 이미 쓰고 있습니다. 떠 있는 브라우저를 `do stop` 으로 끝내거나 --port 로 다른 번호를 주세요.",
              file=sys.stderr)
        sys.exit(2)

    class Server(HTTPServer):
        allow_reuse_address = False

    httpd = Server(("127.0.0.1", args.port), make_handler(bridge, token))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    sf = server_file(args.port)
    with open(sf, "w", encoding="utf-8") as f:
        json.dump({"token": token, "pid": os.getpid(), "out": out}, f)

    try:
        with chrome.open_chrome(args.profile, url="about:blank", headless=args.headless,
                                extra_args=[f"--window-size={WINDOW}"]) as context:
            def hook(pg, opened=False):
                if opened:
                    TARGET["page"] = None      # 새 탭·팝업이 열리면 그쪽을 대상으로 삼는다
                rec.watch_bodies(pg)
                pg.on("request", rec.on_request)
                pg.on("requestfinished", rec.on_done)
                pg.on("requestfailed", rec.on_done)
                # 듣는 쪽이 없으면 confirm() 이 자동으로 취소돼 동작이 조용히 무시된다
                def on_dialog(d):
                    # 기본은 취소다. "정말 삭제하시겠습니까?" 가 자동으로 승인되면 안 된다.
                    DIALOGS.append({"type": d.type, "message": d.message[:300], "answer": args.dialogs})
                    print(f"[browse] dialog({args.dialogs}): {d.message}", file=sys.stderr, flush=True)
                    d.accept() if args.dialogs == "accept" else d.dismiss()
                pg.on("dialog", on_dialog)
            for pg in context.pages:
                hook(pg)
            context.on("page", lambda pg: hook(pg, True))
            if args.url:
                # 기록 핸들러를 건 뒤에 연다. 브라우저를 그 주소로 바로 띄우면 첫 화면의 요청이 빠진다.
                first = run_action(context, rec, {"action": "goto", "url": args.url}, outdir, args)
                if not first.get("ok") or first.get("blocked"):
                    print(f"[browse] 첫 주소 열기: {json.dumps(first, ensure_ascii=False)[:400]}",
                          file=sys.stderr, flush=True)
            print(f"[browse] 준비됨. 포트 {args.port} / 기록 {jsonl}", file=sys.stderr, flush=True)

            browser = context.browser
            deadline = time.time() + args.max_life
            while time.time() < deadline:
                try:
                    cid, cmd = bridge.q.get_nowait()
                except Empty:
                    if browser and not browser.is_connected():
                        print("[browse] 브라우저가 닫혔습니다.", file=sys.stderr, flush=True)
                        break
                    pg = active_page(context)
                    try:
                        # time.sleep 으로 기다리면 playwright 이벤트(요청 기록, dialog)가 처리되지 않는다
                        if pg:
                            pg.wait_for_timeout(150)
                        else:
                            time.sleep(0.3)
                            if not context.pages:
                                print("[browse] 탭이 모두 닫혔습니다.", file=sys.stderr, flush=True)
                                break
                    except Exception:
                        time.sleep(0.2)
                    continue
                del DIALOGS[:]
                try:
                    res = run_action(context, rec, cmd, outdir, args)
                except Exception as e:
                    res = {"ok": False, "error": f"{type(e).__name__}: {str(e)[:600]}"}
                if DIALOGS:
                    res["dialogs"] = list(DIALOGS)   # 이 동작 중에 뜬 alert/confirm 과 처리 결과
                bridge.resolve(cid, res)
                if res.get("stopping"):
                    break
    finally:
        try:
            n = rec.write_har(har)
            print(f"[browse] 종료. 요청 {n}개 → {har}", file=sys.stderr, flush=True)
        except Exception as e:
            print(f"[browse] HAR 저장 실패({e}). {jsonl} 은 남아 있습니다.", file=sys.stderr, flush=True)
        try:
            os.remove(sf)
        except OSError:
            pass


# ------------------------------------------------------------------ do
def send(args):
    sf = server_file(args.port)
    if not os.path.exists(sf):
        print(f"포트 {args.port} 에 떠 있는 브라우저가 없습니다. 먼저 `browse.py serve` 를 백그라운드로 실행하세요.",
              file=sys.stderr)
        return 2
    with open(sf, "r", encoding="utf-8") as f:
        token = json.load(f)["token"]
    cmd = {"action": args.action}
    for k, v in (("selector", args.sel), ("value", args.val), ("url", args.url), ("index", args.index),
                 ("since", args.since), ("limit", args.limit), ("wait", args.wait), ("save", args.save),
                 ("method", args.method), ("dir", args.dir)):
        if v is not None:
            cmd[k] = v
    # 상대 경로는 명령을 친 쪽의 작업 폴더 기준으로 풀어서 보낸다 (serve 의 폴더와 다를 수 있다)
    if cmd.get("save"):
        cmd["save"] = os.path.abspath(cmd["save"])
    if args.in_page:
        cmd["in_page"] = True
    if args.action in ("shot", "screenshot") and cmd.get("value"):
        cmd["value"] = os.path.abspath(cmd["value"])
    if args.action in ("upload", "pick") and cmd.get("value"):
        cmd["value"] = ";".join(os.path.abspath(f) for f in cmd["value"].split(";") if f)
    if args.action == "addcookies":
        # 쿠키 JSON(배열 또는 {"cookies": [...]})을 표준 입력(--val -)이나 파일에서 읽는다. 값은 화면에 찍지 않는다.
        raw = sys.stdin.buffer.read().decode("utf-8-sig") if (args.val in (None, "-")) \
            else open(args.val, "r", encoding="utf-8-sig").read()
        data = json.loads(raw)
        cmd["cookies"] = data.get("cookies", []) if isinstance(data, dict) else data
        cmd.pop("value", None)
    if args.at:
        cmd["at"] = [int(x) for x in args.at.split(",")]
    if args.set:
        cmd["set"] = args.set
    for flag in ("full", "force", "yes", "all"):
        if getattr(args, flag):
            cmd[flag] = True
    req = urllib.request.Request(f"http://127.0.0.1:{args.port}/cmd",
                                 data=json.dumps(cmd, ensure_ascii=False).encode("utf-8"),
                                 headers={"Content-Type": "application/json", "X-Scout-Token": token})
    try:
        with urllib.request.urlopen(req, timeout=320) as r:
            res = json.loads(r.read().decode("utf-8"))
    except urllib.error.URLError as e:
        print(f"브라우저 서버에 연결하지 못했습니다({e}). serve 가 끝났으면 다시 띄우세요.", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    elif args.action == "probe" and res.get("ok"):
        print(f"url: {res['url']}")
        for el in res["elements"]:
            flag = "  [주의: 쓰기 버튼일 수 있음]" if el["risky"] else ""
            print(f"{el['at'][0]:>5},{el['at'][1]:<5} {el['tag']:8} {el['selector'][:60]:60} {el['text'][:40]}{flag}")
    elif args.action == "net" and res.get("ok"):
        print(f"현재 동작: {res['step']} / 지금까지 기록된 요청 {res['total_recorded']}개")
        cur = None
        for r in res["requests"]:
            if r["step"] != cur:
                cur = r["step"]
                print(f"== {cur}")
            tag = {"write": " [쓰기 의심]", "unknown": " [판정 불명]"}.get(r["effect"], "")
            if r.get("doc"):
                tag += " [HTML 문서: 값이 여기에 직접 들어 있을 수 있음]"
            print(f"  [{r['i']}] {r['method']:6} {r['status']} {r['size']:>8,}B  {r['url'][:120]}{tag}")
        if not res["requests"]:
            print("  이 동작 뒤로 나간 API 요청이 없습니다. (--since all 로 전체, --all 로 통계 호출 포함)")
    else:
        print(json.dumps(res, ensure_ascii=False, indent=1))
    return 0 if res.get("ok") else 1


def main():
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="브라우저를 띄워 조작하면서 네트워크를 기록한다.")
    sub = ap.add_subparsers(dest="mode", required=True)

    s = sub.add_parser("serve", help="브라우저를 띄우고 명령을 기다린다 (백그라운드로 실행)")
    s.add_argument("--out", default="capture", help="기록 파일 경로(확장자 제외). 기본 ./capture")
    s.add_argument("--profile", help="로그인 유지용 프로필 이름 (~/.api-scout/profiles/<이름>). 없으면 임시 프로필")
    s.add_argument("--url", help="처음 열 주소")
    s.add_argument("--headless", action="store_true", help="창 없이 실행 (기본은 창을 띄운다)")
    s.add_argument("--port", type=int, default=DEFAULT_PORT)
    s.add_argument("--max-life", type=int, default=3600, help="최대 유지 시간(초)")
    s.add_argument("--dialogs", choices=["accept", "dismiss"], default="dismiss",
                   help="alert/confirm 처리 (기본 dismiss=취소). 실행 중에는 `do dialogs --val accept` 로 바꾼다")

    d = sub.add_parser("do", help="떠 있는 브라우저에 명령 하나를 보낸다")
    d.add_argument("action", help="goto shot probe click fill type press upload pick scroll wait text html eval "
                                  "pages tab cookies addcookies mark net call dialogs stop")
    d.add_argument("--port", type=int, default=DEFAULT_PORT)
    d.add_argument("--sel", help="셀렉터 (probe 가 알려 준 값, text=..., CSS)")
    d.add_argument("--val", help="값: 입력할 글자, 파일 경로, 스크린샷 경로, 표시 이름, 초, JS, '호스트#id'")
    d.add_argument("--url")
    d.add_argument("--at", help="좌표 클릭 x,y (스크린샷 픽셀과 같다)")
    d.add_argument("--index", type=int, help="셀렉터가 여러 개 맞을 때 n번째")
    d.add_argument("--since", help="net: 이 동작 번호부터 (기본 현재 동작, all 은 전체)")
    d.add_argument("--limit", type=int)
    d.add_argument("--wait", type=int, help="동작 뒤 기다릴 시간(ms)")
    d.add_argument("--set", action="append", metavar="KEY=VALUE", help="call: 값 바꾸기 (h:헤더, b:본문 필드)")
    d.add_argument("--method", help="call 에 URL 을 직접 줄 때의 메서드")
    d.add_argument("--save", help="call: 응답 본문을 이 파일에 저장")
    d.add_argument("--dir", help="call: 카탈로그 폴더")
    d.add_argument("--in-page", action="store_true",
                   help="call: 열린 탭 안에서 fetch 로 보낸다 (페이지 밖 요청이 403 으로 막히는 사이트)")
    d.add_argument("--full", action="store_true", help="shot: 페이지 전체")
    d.add_argument("--force", action="store_true", help="click/pick: 가려진 요소도 누른다")
    d.add_argument("--yes", action="store_true", help="쓰기 가능성이 있는 동작을 실행한다. 사용자 승인 뒤에만 쓴다.")
    d.add_argument("--all", action="store_true", help="net: 통계·광고 호출도 포함")
    d.add_argument("--json", action="store_true", help="결과를 JSON 그대로 출력")

    args = ap.parse_args()
    if args.mode == "serve":
        serve(args)
        return 0
    return send(args)


if __name__ == "__main__":
    sys.exit(main())
