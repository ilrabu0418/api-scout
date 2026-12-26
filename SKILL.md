---
name: api-scout
description: Use when a website's internal API, hidden endpoint, or XHR/fetch call must be found, reproduced, or reused — "이 사이트 API 찾아줘", "이 버튼 누르면 뭐 호출해", "네트워크 캡처", "HAR 분석", "엔드포인트 찾아줘", "브라우저 띄워서 눌러보면서 찾아줘", "로그인하고 캡처", "업로드/등록 API 찾아줘", "저번에 찾은 API 다시 써줘", "find the API behind this page", "reverse engineer this site's API", "capture network traffic", a .har file to analyze. Also when a page needs a real logged-in browser to read. Not for plain web search or for downloading video/subtitles.
---

# api-scout

실제 브라우저를 띄워 조작하면서 네트워크 요청을 전부 기록하고, 그 안에서 원하는 기능의 요청을 찾아 재호출로 확인한 뒤, 사이트별 카탈로그에 기록한다. 다음에 같은 사이트를 다루면 카탈로그에서 먼저 찾는다.

**원칙: 캡처에는 캡처하는 동안 실제로 일어난 요청만 들어 있다.** 목록·검색은 페이지를 열면 나가지만, 등록·수정·삭제·업로드는 그 동작을 실제로 해야 기록된다.

스크립트는 이 스킬 폴더의 `scripts/` 에 있다. 아래 명령은 그 폴더에서 실행한다. Windows 에서는 `PYTHONIOENCODING=utf-8` 을 붙인다.

## 처음 한 번

```bash
pip install playwright curl_cffi      # curl_cffi 는 없어도 동작한다(재호출이 봇 차단에 더 잘 걸린다)
```

크롬·엣지·크로미움 중 설치된 것을 그대로 쓴다. 하나도 없으면 `python -m playwright install chromium`.

## 순서

1. **카탈로그부터 찾는다.** `python catalog.py find <기능 낱말>` 과 `python catalog.py list <host>`. 있으면 6번으로 가서 아직 동작하는지만 확인한다.
2. **무엇을 찾는지 한 문장으로 정한다.** 어떤 화면의 어떤 동작인지, 읽기인지 쓰기인지, 로그인이 필요한지. 쓰기라면 실제 계정에 무엇이 생기는지와 되돌리는 방법을 사용자와 먼저 정한다.
3. **브라우저를 띄운다.** 반드시 백그라운드로 실행한다.
   ```bash
   python browse.py serve --out <작업폴더>/capture --profile <사이트이름> --url https://...
   ```
   `--out` 은 확장자를 뺀 파일 경로다. `capture.jsonl`, `capture.har`, 스크린샷 `shot.png` 가 같은 폴더에 만들어진다. 준비되기까지 몇 초가 걸리므로 `do pages` 가 응답할 때까지 기다린 뒤 진행한다.
   로그인이 필요하면 사용자에게 "열린 창에서 직접 로그인해 주세요"라고 요청하고, `do cookies` 로 로그인됐는지 확인한다. `--profile` 을 주면 로그인 상태가 다음 실행에도 유지된다.
4. **한 번에 한 동작씩 조작하고, 매번 나간 요청을 본다.**
   ```bash
   python browse.py do shot            # 경로를 돌려준다. 그 이미지를 읽어 화면을 확인한다
   python browse.py do probe           # 누를 수 있는 요소: 좌표, 셀렉터, 글자
   python browse.py do click --sel "text=리뷰"
   python browse.py do net             # 방금 동작에서 나간 API 요청 (요청 번호 포함)
   ```
   `net` 에는 API 요청과 HTML 문서 요청이 나온다. `probe` 에 원하는 입력칸이 없으면 버튼을 눌러야 열리는 검색창·모달인지 `shot` 으로 확인한다.
   사용자가 창을 직접 조작할 때는 먼저 `do mark --val "사용자: 글 1건 등록"` 으로 구간을 표시하고, 끝났다는 말을 들은 뒤 `do net` 을 본다. 표시한 이름은 다음 `mark` 까지 이어지는 동작 이름 뒤에 `<이름>` 으로 붙는다.
5. **원하는 요청을 고른다.** 화면에 보이는 값으로 찾는 방법이 가장 빠르다.
   ```bash
   python analyze.py <capture>.jsonl --grep "화면에 보이는 값"   # 그 값이 들어 있는 응답과 JSON 경로
   python analyze.py <capture>.jsonl --steps                    # 동작마다 나간 요청
   python analyze.py <capture>.jsonl --show <번호>              # 헤더·본문·응답 상세
   ```
   브라우저가 떠 있는 동안에도 `.jsonl` 을 바로 읽을 수 있다.
6. **재호출로 확인한다.** 화면에서 한 번 나갔다는 것만으로는 재사용할 수 있는지 알 수 없다.
   ```bash
   python replay.py <capture>.jsonl --index <번호> --no-auth   # 쿠키 없이도 되는지
   python replay.py <capture>.jsonl --index <번호>             # 캡처 당시 쿠키·헤더 그대로
   python replay.py <capture>.jsonl --index <번호> --set page=2  # 파라미터가 실제로 듣는지
   ```
7. **카탈로그에 기록한다.** 확인한 것만 넣는다.
   ```bash
   python catalog.py add <capture>.jsonl --index <번호> --name "리뷰 목록 조회" --id review-list --note "page 는 1부터, 한 번에 20개"
   python catalog.py verify <host> review-list --capture <capture>.jsonl
   ```
   `add` 는 캡처한 내용을 옮겨 적기만 하고(인증: 확인 안 함), `verify` 가 실제로 한 번 호출해 쿠키·토큰 없이 되는지 기록한다.
   `--note` 에는 재호출하면서 알아낸 것(페이지 규칙, 필수 헤더, 실패한 조합)을 적는다.
8. **끝낸다.** `python browse.py do stop` 을 실행하면 `<capture>.har` 이 저장된다. 사용자에게는 찾은 엔드포인트, 인증 필요 여부, 재호출 결과, 카탈로그 위치를 알린다.

## 명령 요약

| 명령 | 하는 일 |
|---|---|
| `browse.py serve` | 브라우저를 띄우고 기록을 시작한다. `--headless`, `--port`, `--max-life 초` |
| `do goto --url` / `scroll` / `wait --val 초` | 이동, 스크롤(지연 로딩 요청 유발), 기다리기 |
| `do shot [--val 경로] [--full]` | 스크린샷. 경로를 안 주면 `--out` 폴더의 `shot.png` 를 덮어쓴다. 픽셀 좌표가 `--at` 좌표와 같다 |
| `do probe` | 화면에 보이는 버튼·링크·입력칸 목록(웹 컴포넌트 안쪽 포함) |
| `do click --sel S` / `--at x,y` / `--index n` / `--force` | 클릭 |
| `do fill --sel S --val 글자` / `type --sel S --val 글자` / `press --val Enter` | 입력(한 번에 넣기), 한 글자씩 치기(자동완성처럼 키 입력마다 요청이 나가는 칸), 키 |
| `do upload --sel "input[type=file]" --val 경로 --yes` / `pick --sel 버튼 --val 경로 --yes` | 파일 올리기. 버튼을 눌러야 파일 창이 뜨는 화면은 `pick`. 파일을 넣는 즉시 서버로 올라가는 화면이 많아 항상 사용자 승인 뒤 `--yes` 가 필요하다 |
| `do dialogs --val accept\|dismiss` | alert/confirm 처리 방식. 기본은 취소(dismiss)다. 동작 중에 뜬 창의 문구와 처리 결과는 그 동작의 결과에 `dialogs` 로 나온다 |
| `do text [--sel S]` / `html` / `eval --val JS` | 화면 글자, HTML, 페이지 안에서 JS 실행 |
| `do pages` / `tab --index n` / `tab --val close` | 탭·팝업 목록, 조작할 탭 바꾸기. 새 탭이 열리면 그 탭이 대상이 된다 |
| `do mark --val 이름` | 지금부터의 요청에 이 이름을 붙인다 |
| `do net [--since n\|all] [--all]` | 동작 뒤에 나간 API 요청 |
| `do call --val "host#id"` 또는 `--val URL` | 로그인된 브라우저의 쿠키로 요청을 한 번 보낸다. `--in-page` 를 붙이면 열린 탭 안에서 fetch 로 보낸다(같은 호스트의 페이지가 열려 있어야 한다) |
| `do cookies [--val URL]` | 쿠키 이름 목록(값은 내보내지 않는다) |
| `do addcookies --val -` (표준 입력) 또는 `--val 파일` | 다른 곳에 보관 중인 로그인 쿠키(JSON 배열)를 메모리로 넣는다. `--profile` 없이 띄웠다면 종료할 때 함께 사라진다. 세션을 한 곳에서만 관리하는 환경에서 쓴다 |
| `analyze.py F` `--steps` `--grep` `--show N` `--host` `--all` `--json` | 캡처 분석. 크롬 F12 에서 내보낸 `.har` 도 읽는다 |
| `replay.py F --list` `--index N` `--no-auth` `--set k=v` `--save` | 재호출 |
| `catalog.py find/list/add/show --curl/verify/mark/export/rm` | 카탈로그. 프로젝트 안에 두려면 `catalog.py --dir <폴더> list` 처럼 하위 명령 앞에 `--dir` 을 쓴다 |

## 지켜야 할 것

- **쓰기 동작은 사용자 승인 뒤에만 한다.** 무엇이 일어나는지 사용자에게 알리고 승인을 받은 뒤 `--yes` / `--yes-write` 를 붙인다. 승인은 그 동작 하나에만 유효하다. 도구가 거부하는 경우는 아래와 같다.
  - `click`: 등록·삭제·결제 같은 글자의 버튼, 글자를 읽을 수 없는 iframe 안의 좌표
  - `press Enter`: POST 폼이거나 제출 버튼이 쓰기 글자인 폼 (검색처럼 조회가 분명하면 `--yes`)
  - `upload` / `pick`: 항상
  - `replay.py` / `catalog.py verify` / `do call`: 읽기로 판정되지 않은 요청. `--set` 으로 바꾼 값까지 넣어 판정한다
  - confirm 창: 기본이 취소다. 사용자가 승인한 삭제를 실행할 때만 `do dialogs --val accept` 로 바꾸고, 끝나면 `dismiss` 로 되돌린다
- **이 확인은 글자를 보고 하는 추정이라 빠지는 것이 있다.** 아이콘만 있는 버튼은 걸리지 않는다. 누르기 전에 `shot` 으로 무슨 버튼인지 확인하고, 누른 뒤 `net` 에 `[쓰기 의심]` 이 나오면 즉시 사용자에게 알린다. `eval` 로 버튼을 누르거나 요청을 보내서 확인을 건너뛰지 않는다.
- **승인받은 쓰기 요청은 한 번만 보낸다.** 시간 초과나 오류가 나도 다시 보내지 않고, 화면에서 실제로 처리됐는지 먼저 확인한다.
- **아이디·비밀번호·인증번호는 사용자가 창에서 직접 입력한다.** 비밀번호 칸은 `fill` 이 거부한다.
- **사용자 본인의 계정이나 권한을 받은 대상에만 쓴다.** 공개 API 가 따로 있으면 그쪽을 먼저 확인한다.
- **요청 간격을 둔다.** 재호출을 반복해 데이터를 모을 때는 같은 호스트에 1초 이상 간격을 두고, 429·403 이 이어지면 멈추고 기다린다. 차단 응답에 같은 요청을 되풀이하지 않는다.
- **캡처 파일에는 쿠키와 토큰이 그대로 들어 있다.** `.jsonl` `.har` 과 프로필 폴더는 공유하거나 커밋하지 않는다. 공유하는 것은 카탈로그(`catalog.py export`)이고, 여기에는 비밀값이 `<secret:길이>` 로만 들어 있다.

## 안 찾아질 때

| 증상 | 할 일 |
|---|---|
| `--grep` 에 값이 안 나온다 | 캡처를 시작하기 전에 받은 데이터일 수 있다. 새로고침(`goto`)한 뒤 다시 찾는다. 숫자는 쉼표가 있는 형태와 없는 형태를 함께 찾아 주지만 단위(명, 원)는 빼고 넣는다 |
| `--grep` 결과가 "HTML 문서 등, API 아님" 이다 | 서버가 HTML 에 직접 넣은 값이다. 따로 부를 API 가 없으므로 그 문서 주소를 받아 파싱해야 한다 |
| 클릭했는데 `net` 이 비어 있다 | 이미 받아 둔 데이터를 다시 그린 것이다. `do net --since all` 로 앞선 요청을 본다 |
| 요청이 너무 많다 | `--host` 로 좁히고, `mark` 를 찍은 뒤 동작 하나만 하고 `net` 을 본다 |
| GraphQL 이라 주소가 전부 같다 | `--show` 로 본문의 `operationName` 을 보고 `--grep` 에 그 이름을 넣는다 |
| 쿠키를 넣어 재호출해도 401·403 | CSRF 토큰이나 서명 헤더가 요청마다 바뀌는 경우다. `--show --secrets` 로 헤더를 보고, 값이 어느 응답에서 왔는지 `--grep` 으로 찾는다. 안 되면 `do call` 로 브라우저 안에서 호출한다 |
| 화면에서는 되는데 `do call`·`replay.py`·`verify` 가 전부 403 | 봇 차단(Akamai 등)이 페이지 밖 요청을 막는 사이트다(쿠팡이 이렇다). 그 사이트 페이지를 연 채 `do call --in-page` 로 보낸다. 여러 건을 모을 때는 2초 안팎 간격을 두고, 수십 건 뒤 403 으로 바뀌면 속도 제한이므로 멈추고 쉰다 |
| `goto` 결과에 `blocked` 가 있다 | 창을 띄운 상태에서 사용자가 한 번 통과하면 같은 프로필로는 계속 열린다. 프로필을 새로 만들지 않는다 |
| 업로드 요청을 재현하려 한다 | `--show` 로 파트 구성(파일 파트와 글자 파트)을 확인한다. 글자 파트 하나만 빠져도 400·408 이 난다. 5MB 를 넘는 본문은 크기만 기록되고, 큰 바이너리 파일은 내용이 빠질 수 있다 |
| 팝업·새 탭의 첫 요청이 없다 | 탭이 열린 직후의 요청은 기록이 시작되기 전에 나갈 수 있다. 그 탭에서 `goto` 로 같은 주소를 다시 연다 |
| 기능 호출인데 목록에 없다 | 주소에 `/analytics/`, `/tracking/`, `/log` 가 들어 있으면 통계 호출로 숨겨진다. `--all` 을 붙인다 |
| `do` 가 "떠 있는 브라우저가 없습니다" | serve 가 끝났다. 백그라운드 출력을 확인하고 다시 띄운다. 같은 프로필의 창이 이미 열려 있으면 실패한다 |

## 함께 쓰는 스킬

아래 스킬이 설치돼 있으면 해당 단계에서 함께 쓴다. 없으면 이 문서의 절차만으로 진행한다.

| 단계 | 스킬 | 쓰는 경우 |
|---|---|---|
| 1번 앞 | `insane-search` | 그 사이트에 공개 API 가 있는지 먼저 본다(Phase 0 표). 로그인 없이 페이지 본문 하나만 필요하면 브라우저를 띄우지 않고 `python3 -m engine "<URL>"` 로 끝낸다 |
| 2번 | `superpowers:brainstorming` | 목적이 한 문장으로 정리되지 않을 때. 조회인지 쓰기인지, 결과를 어디에 쓸지 정한다 |
| 6번 | `insane-search` | 쿠키가 필요 없는 요청인데 `replay.py` 가 차단(`차단(cloudflare…)`, 403)으로 끝날 때. `python3 -m engine "<API 주소>" --trace --json` 으로 다른 TLS 지문·Referer 조합을 시험하고, 통과한 조합을 카탈로그 `--note` 에 적는다. 속도 제한(429)에는 쓰지 않는다 |
| 6번 | `superpowers:systematic-debugging` | 같은 요청이 브라우저에서는 되고 재호출에서는 안 될 때. 헤더를 하나씩 빼 보기 전에 원인 가설부터 세운다 |
| 8번 | `superpowers:verification-before-completion` | "찾았다"고 보고하기 전에. 재호출 출력이 실제로 성공이었는지 확인한다 |
| 8번 뒤 | `superpowers:writing-plans` | 찾은 API 로 연동 코드를 만들 때 |

역할 구분: `insane-search` 는 주소 하나의 내용을 브라우저 없이 받아 오는 도구이고, 이 스킬은 어떤 주소를 불러야 하는지를 브라우저에서 찾아 기록하는 도구다. 로그인 세션이 필요한 요청은 `insane-search` 로 보내지 않는다.

## 파일 위치

- 프로필: `~/.api-scout/profiles/<이름>/` (로그인 유지)
- 카탈로그: `~/.api-scout/catalog/<host>.json`
- 위치를 바꾸려면 환경 변수 `API_SCOUT_HOME`, 브라우저를 지정하려면 `API_SCOUT_CHROME`

## 스스로 고치기

쓰다가 아래 신호를 보면 우회하지 말고 이 스킬의 파일을 고친다. 고친 뒤 작은 사이트 하나로 serve → goto → net → stop 을 돌려 확인하고, 아래 변경 기록에 한 줄을 남긴다.

| 신호 | 뜻 | 고칠 곳 |
|---|---|---|
| 기능 호출이 숨겨지거나, 통계 호출이 계속 보인다 | 잡음 목록이 맞지 않는다 | `lib.py` 의 `NOISE` |
| 분명한 조회 버튼을 `click` 이 막거나, 쓰기 버튼을 그냥 누른다 | 위험 문구 목록이 맞지 않는다 | `browse.py` 의 `RISKY` |
| 카탈로그에 토큰 값이 그대로 들어갔다 | 비밀값 이름 규칙에 빠진 이름이 있다 | `lib.py` 의 `SECRET_KEY`, `SECRET_HEADER` |
| API 가 목록에 안 나오거나 정적 파일이 나온다 | 판별 규칙이 맞지 않는다 | `lib.py` 의 `is_api` |
| playwright 를 올린 뒤 `serve` 가 오류로 끝난다 | 이벤트·메서드 이름이 바뀌었다 | `browse.py` 의 `Recorder.build`, `serve` |
| 브라우저를 못 찾는다 | 설치 경로가 목록에 없다 | `chrome.py` 의 `chrome_path` |

## 변경 기록

- 2026-12-27 `do call --in-page` 추가(열린 탭 안 fetch). 쿠팡 리뷰 API 가 `do call`·`replay`·`verify` 에는 403, 탭 안 fetch 에는 200 이어서 넣었다. httpbin 으로 동작 확인, 쿠팡에서는 앞선 약 60회 호출 뒤 403 이 나와 이 옵션으로는 200 을 확인하지 못했다(같은 주소를 `do eval` fetch 로는 53건 받음). `do call` 이 403 이면 `--in-page` 안내가 나온다.

- 2026-12-20 네이버 통계 호출(veta·nlog·tivan)과 `/_next/data/` 를 잡음에 추가, fetch 로 미리 받는 css·js 를 API 목록에서 제외, 카탈로그 `verify` 의 쿼리 조립 오류 수정.
- 2026-12-20 `do addcookies` 추가, insane-search·superpowers 와 함께 쓰는 단계 정리.
- 2026-12-20 처음 작성. 브라우저 조작·기록, 분석, 재호출, 카탈로그. 실사용 시험과 코드 검토를 거쳐 쓰기 확인(폼 제출·업로드·confirm 창), 비밀값 가림, 업로드 본문 기록을 보강.
