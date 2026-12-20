# -*- coding: utf-8 -*-
"""설치된 크롬(또는 엣지·크로미움)을 평범한 프로세스로 띄우고 원격 디버깅 포트로 붙는다.

playwright 의 launch() 로 띄우면 --enable-automation 이 붙어 navigator.webdriver 가 true 가 되고,
로그인 화면이 이 값을 보고 캡챠를 거는 사이트가 많다. 브라우저를 먼저 띄운 뒤 CDP 로 붙으면
그 값이 false 로 유지된다.

환경 변수:
    API_SCOUT_HOME    프로필·카탈로그 보관 폴더 (기본 ~/.api-scout)
    API_SCOUT_CHROME  브라우저 실행 파일 경로를 직접 지정
"""
import contextlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request


def home():
    p = os.environ.get("API_SCOUT_HOME") or os.path.join(os.path.expanduser("~"), ".api-scout")
    os.makedirs(p, exist_ok=True)
    return p


def profile_dir(name):
    """이름이면 ~/.api-scout/profiles/<이름>, 경로 구분자가 있으면 그 경로를 그대로 쓴다."""
    if os.sep in name or "/" in name:
        p = os.path.abspath(name)
    else:
        p = os.path.join(home(), "profiles", name)
    os.makedirs(p, exist_ok=True)
    return p


def chrome_path():
    env = os.environ.get("API_SCOUT_CHROME")
    if env and os.path.exists(env):
        return env
    cands = []
    if sys.platform.startswith("win"):
        for base in (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMFILES(X86)"),
                     os.environ.get("LOCALAPPDATA")):
            if base:
                cands.append(os.path.join(base, r"Google\Chrome\Application\chrome.exe"))
        for base in (os.environ.get("PROGRAMFILES(X86)"), os.environ.get("PROGRAMFILES")):
            if base:
                cands.append(os.path.join(base, r"Microsoft\Edge\Application\msedge.exe"))
    elif sys.platform == "darwin":
        cands += ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                  os.path.expanduser("~/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                  "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                  "/Applications/Chromium.app/Contents/MacOS/Chromium"]
    else:
        for exe in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
                    "microsoft-edge"):
            w = shutil.which(exe)
            if w:
                cands.append(w)
    for p in cands:
        if p and os.path.exists(p):
            return p
    # 마지막 수단: playwright 가 내려받은 크로미움 (python -m playwright install chromium)
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            exe = p.chromium.executable_path
        if exe and os.path.exists(exe):
            return exe
    except Exception:
        pass
    raise RuntimeError("브라우저를 찾지 못했습니다. 크롬을 설치하거나 API_SCOUT_CHROME 에 실행 파일 경로를 넣어 주세요.")


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _version(port, timeout=40):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=1) as r:
                return json.loads(r.read().decode("utf-8"))
        except Exception:
            time.sleep(0.4)
    return None


def _stop(proc, grace=0):
    if grace:
        try:
            proc.wait(timeout=grace)      # Browser.close 를 받은 크롬이 쿠키를 저장하고 스스로 끝나기를 기다린다
            return
        except Exception:
            pass
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _headless_ua(exe):
    """headless UA 의 'HeadlessChrome' 을 'Chrome' 으로 바꾼 값. 이 낱말만 보고 막는 사이트가 있다.
    버리는 프로필로 잠깐 띄워 실제 버전 문자열을 읽으므로 버전을 하드코딩하지 않는다."""
    tmp = tempfile.mkdtemp(prefix="api-scout-ua-")
    port = _free_port()
    proc = subprocess.Popen([exe, f"--remote-debugging-port={port}", f"--user-data-dir={tmp}",
                             "--no-first-run", "--no-default-browser-check", "--headless=new",
                             "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        v = _version(port) or {}
        return (v.get("User-Agent") or "").replace("HeadlessChrome/", "Chrome/") or None
    finally:
        _stop(proc)
        time.sleep(1)
        shutil.rmtree(tmp, ignore_errors=True)


@contextlib.contextmanager
def open_chrome(profile=None, url="about:blank", headless=False, extra_args=None):
    """browser_context 를 준다. profile 이 없으면 끝날 때 버리는 임시 프로필을 쓴다.

    같은 프로필로 브라우저를 동시에 두 개 열면 프로필 잠금 때문에 두 번째가 실패한다.
    """
    from playwright.sync_api import sync_playwright
    exe = chrome_path()
    tmp = None
    if profile:
        prof = profile_dir(profile)
    else:
        prof = tmp = tempfile.mkdtemp(prefix="api-scout-prof-")
    port = _free_port()
    args = [exe, f"--remote-debugging-port={port}", f"--user-data-dir={prof}",
            "--no-first-run", "--no-default-browser-check"]
    if headless:
        args.append("--headless=new")
        ua = _headless_ua(exe)
        if ua:
            args.append(f"--user-agent={ua}")
    args += list(extra_args or [])
    args.append(url)
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    closing = False
    try:
        if not _version(port):
            raise RuntimeError("브라우저 디버깅 포트가 열리지 않았습니다. 같은 프로필로 열린 창이 있으면 닫고 다시 실행해 주세요.")
        with sync_playwright() as p:
            b = p.chromium.connect_over_cdp(f"http://127.0.0.1:{port}")
            ctx = b.contexts[0]
            if not ctx.pages:
                ctx.new_page()
            try:
                yield ctx
            finally:
                # 강제 종료하면 방금 로그인한 쿠키가 프로필에 저장되지 않을 수 있어 먼저 정상 종료를 요청한다
                try:
                    b.new_browser_cdp_session().send("Browser.close")
                    closing = True
                except Exception:
                    closing = False
                try:
                    b.close()
                except Exception:
                    pass
    finally:
        _stop(proc, grace=8 if closing else 0)
        if tmp:
            time.sleep(1)
            shutil.rmtree(tmp, ignore_errors=True)
