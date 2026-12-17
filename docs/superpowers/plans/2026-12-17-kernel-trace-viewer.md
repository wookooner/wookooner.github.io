# Kernel Trace Viewer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `/kernel-map/trace/` 페이지: 추적 하나·갈래 하나를 단계 × 인스턴스 격자로 보여 주고, 오른쪽 패널에서 P2·P3·P4·P5·P7을 보여 준다.

**Architecture:** `trace.js`(기존, 수정 안 함)가 계산한다. 새 순수 모듈 `trace-view.js`가 격자 행·열, 해시, 링크를 만든다(Node 테스트). `kernel-map-trace.html`은 DOM만 그린다.

**Tech Stack:** Jekyll `layout: null` 페이지, 바닐라 JS(ES5 스타일 IIFE + UMD), Node `node:test`.

**Spec:** `docs/kernel-map/TRACE-UI.md`

## Global Constraints

- 기존 `kernel-map.html`, `model.js`, `_data/kernel_map.yml`, `trace.js`, `_data/kernel_trace.yml`은 바꾸지 않는다.
- 색·글꼴 변수는 `kernel-map.html`의 `:root`와 같은 값을 쓴다.
- 표지 문구는 "학습 표지"로 쓰고, 근거 문서 링크와 함께 보인다. 표지 색은 빨강이 아니라 호박색(`--boundary: #e3b341` 계열)이다.
- `mistake` 갈래가 선택되면 상단 띠: "학습용 오류 갈래: 문서가 하지 말라는 동작을 일부러 넣은 예. 실제 드라이버 동작이 아님".
- 근거 등급: doc = 링크, inferred = 점선 테두리 + "추론" 배지 + because 링크, symbol/book = 배지 + cite.
- 맵 링크: `/kernel-map/view/#<encodeURIComponent(name)>`.

## Review Focus

- 해시에 없는 추적/갈래/단계/인스턴스 id → 첫 추적·첫 갈래로 떨어지고 오류 없이 그린다 (`parseHash` + `normalize` 테스트).
- `only:`로 갈래에서 빠진 인스턴스 → 그 갈래 격자에 열이 생기지 않는다 (`grid` 테스트).
- 비교 갈래가 현재 갈래와 같음 → 비교 없음으로 처리 (`normalize` 테스트).
- op가 같은 인스턴스를 두 역할로 건드림(예: capture from/to가 다른 인스턴스, map의 from/to) → 각 열에 한 번씩, 역할 표기 포함 (`grid` 테스트).
- trace.json fetch 실패 → 화면에 오류 문구, 빈 화면 아님 (수동 확인).

---

### Task 1: 순수 뷰 모듈 `trace-view.js`

**Files:**
- Create: `assets/kernel-map/trace-view.js`
- Test: `tools/test/kernel-trace-view.test.cjs`
- Modify: `.github/workflows/pages-deploy.yml` (테스트 목록에 새 파일 추가)

**Interfaces:**
- Consumes: `KernelTrace.analyze(def, v)`, `.compare(def,a,b)`, `.variants(def)`.
- Produces (UMD, 브라우저 전역 `KernelTraceView`):
  - `family(origin) → "user"|"kernel"|"config"|"device"` (U.* → user, CFG → config, HW → device, 그 외 kernel)
  - `grid(A, cmp?) → { columns:[{id,label,origin,family,node,first,last,freed,live}], rows:[{id,index,do,by,ctx,changed:[key],ctl,control:[crossing],data:[crossing],flags,cells:{[inst]:[{op,role,j,text,flags:[code],diff:"A"|"B"|null}]}}] }` — 열 순서는 첫 등장 단계, 같으면 선언 순서. `first/last` = 타임라인 index 최소·최대, `freed` = 해제 단계 index 또는 null. `changed` = 앞 단계와 값이 다른 ctx 키(첫 단계는 정의된 키 전부). `cmp`가 있으면 onlyA op는 diff "A", onlyB op는 현재 갈래(=A 기준) 격자에 없으므로 `rows[i].onlyB:[op]`로 붙인다.
  - `opText(op, inst) → string` 예: capture from=inbuf to=sysbuf → inbuf 열 "capture →sysbuf", sysbuf 열 "capture ←inbuf"; check → "check.len"; resolve(mode) → "resolve (UserMode)".
  - `parseHash(str) → {trace,variant,step,instance,cmp}` (형식 `#t=ioctl&v=neither&s=handle&i=inbuf&c=buffered`)
  - `formatHash(state) → string`
  - `normalize(state, defs) → state` 없는 id 보정, cmp===variant면 null.
  - `learnUrl(src)`: `kernel-map.html`의 learnUrl과 같은 규칙, `https://`는 그대로.
  - `mapUrl(base, name)`.

- [ ] **Step 1: 실패하는 테스트** — `family`, `opText`(capture 양쪽), `grid`(ioctl `neither-twice`: inbuf 열에 read 2개, 그 중 하나의 flags에 "W2"; `buffered`에 sysbuf 열 있음, `neither`에 없음; 행 `syscall`의 control에 B1; 첫 행 changed에 mode 포함), `grid` with compare(buffered vs neither: buffers 행 inbuf 칸 capture의 diff "A", onlyB 길이 ≥1), `parseHash/formatHash` 왕복, `normalize`(없는 trace → 첫 추적, cmp=variant → null), `learnUrl("wdm/nf-wdm-probeforread.md")` = `https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-probeforread`. 데이터는 `js-yaml` 없이 `_site/assets/kernel-map/trace.json`이 아니라 `_data/kernel_trace.yml`를 읽어야 하므로, 기존 `kernel-trace.test.cjs`가 쓰는 로더를 확인해 같은 방식으로 읽는다.
- [ ] **Step 2:** `node --test tools/test/kernel-trace-view.test.cjs` → FAIL(모듈 없음)
- [ ] **Step 3:** 구현
- [ ] **Step 4:** 같은 명령 → PASS, `node --test tools/test/*.cjs` 전체 PASS
- [ ] **Step 5:** 커밋

### Task 2: 페이지 `kernel-map-trace.html`

**Files:**
- Create: `kernel-map-trace.html` (front matter `layout: null`, `permalink: /kernel-map/trace/`, `sitemap: false`)

**Interfaces:**
- Consumes: Task 1 전부, `/assets/kernel-map/trace.json` (`{traces:[…]}`), `/assets/kernel-map/trace.js`.

구성(스펙 "화면"절 그대로): 상단 바(← 맵, 추적 select, 갈래 버튼, 비교 select), mistake 띠, 격자(표: 단계 머리 3열 + 인스턴스 열, 제어 경계 행), 오른쪽 패널(선택 상세 + 탭 경계 장부/입력/표지), ≤900px에서 단계 카드 목록.
상태 `{trace,variant,step,instance,cmp}` 하나, 바뀔 때마다 `render()` 전체 재그리기 + `location.hash` 갱신(`history.replaceState`). 키보드: `↑`/`↓` 단계 이동, `Esc` 선택 해제.

- [ ] **Step 1:** 페이지 작성
- [ ] **Step 2:** `bundle exec jekyll build` 후 `_site`를 정적 서버로 열고 Playwright로 확인: ioctl/neither-twice에서 띠 보임, inbuf 열 ⚑W2, B1 경계 줄, 인스턴스 클릭 시 렌즈, 경계 장부 탭에 DATA 항목의 사용 전/후, 비교 buffered 선택 시 A/B 표시, 900px 이하 카드 목록, 6개 추적 모두 콘솔 오류 없음.
- [ ] **Step 3:** 커밋

### Task 3: 문서·연결

**Files:**
- Modify: `docs/kernel-map/README.md` (추적 모델 표에 페이지 행 추가, "화면은 아직 없음" 문구 갱신)
- Modify: `docs/kernel-map/RESEARCH.md` 9장 첫 문단에 디자인 문서 링크

- [ ] **Step 1:** 수정, htmlproofer 포함 README 7장 검사 실행 → 통과
- [ ] **Step 2:** 커밋, `main` push
