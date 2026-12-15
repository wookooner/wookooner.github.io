# Kernel Map 뷰어 UI 구조 (설계 검토용)

> 아래 구조와 수치는 P0·P1 적용 전 기록입니다. 2026-12-15 변경으로 모델에서 메모리 관계와 상속·영역별 목록을 계산하고, 두 탭의 공통 영역인 `#km-state`에서 재생·시나리오의 메모리 상태를 표시합니다. 변경된 규칙은 [README](README.md#메모리-관계와-수명)에 있습니다.

이 문서는 `/kernel-map/view/` 뷰어의 UI 구조를 설명합니다. 다른 사람이나 AI가 설계를 검토할 수 있도록, 코드에 실제로 있는 내용만 적고 알려진 약점은 따로 모았습니다(9장). 사용법은 [README.md](README.md)에 있습니다.

기준 커밋: `45b4dbc` (브랜치 `claude/sweet-carson-3tftw0`, `main`과 같음).

---

## 1. 한눈에 보기

| 항목 | 내용 |
|---|---|
| 목적 | Windows 커널의 함수·구조체·필드·모듈·설정값 약 3,500개를 "시스템 단계(행) × 선언 공개 수준(열)" 표로 보여 주는 학습용 지도. 공개 문서에 근거한 실행 흐름은 애니메이션으로 재생 |
| 형태 | 정적 사이트(Jekyll, GitHub Pages)의 페이지 하나. 서버 없음 |
| 기술 | 바닐라 JS(ES5 스타일, IIFE 하나) + D3 v7(SVG, zoom) + CSS. 빌드 도구·프레임워크·번들러 없음 |
| 데이터 | 빌드 때 Ruby 플러그인이 만든 `data.json` 하나(약 7 MB)를 `fetch` |
| 상태 저장 | `localStorage`만 씀(사용자가 추가한 노드, 행 높이, 패널 너비, 미니 그래프 크기, 심볼 프로필 선택) |

### 파일

| 파일 | 줄 수 | 역할 |
|---|---|---|
| `kernel-map.html` | 3,421 | **UI 전부.** Jekyll front matter + `<style>` + 마크업 + 메인 스크립트(IIFE 하나) |
| `assets/kernel-map/model.js` | 617 | DOM과 무관한 **순수 모델**. `data.json` → 노드·간선·레이어·열·시나리오. Node 단위 테스트 대상 |
| `assets/kernel-map/d3.v7.min.js` | – | D3 (selection, zoom, transition) |
| `_plugins/glossary.rb` | – | 빌드 때 `data.json` 생성(노트 + 오버레이 + C 선언 + PDB 심볼 프로필) |
| `_data/kernel_map.yml` | – | 오버레이: 레이어·열·흐름 간선·메모리 영역·시나리오·핵심 노드 |
| `_glossary/**/*.md` | 3,474개 | 노드의 원천. front matter(`kind`, `decl`, `defined_in`, `edges` …) + 본문 |
| `_data/wdk_structs.json` | – | 헤더에서 추출한 C 선언 |
| `_data/symbols/*.json` | – | PDB 심볼 프로필(비공개 구조체 레이아웃) |
| `tools/kernel-map-standalone.cjs` | – | HTML + JS + 데이터를 파일 하나(`standalone.html`)로 묶음 |
| `_tabs/kernel-map.md` | – | 블로그 탭의 소개 페이지(`/kernel-map/`) |

---

## 2. 데이터 흐름

```
_glossary/*.md ─┐
_data/kernel_map.yml ─┤  (jekyll build)            (브라우저)
_data/wdk_structs.json ─┼─ _plugins/glossary.rb ─▶ data.json ─▶ model.js buildModel() ─▶ model
_data/symbols/*.json ─┘                                                                    │
                                                 localStorage(사용자 추가) ─────────────────┘
                                                                                           ▼
                                                       kernel-map.html: rebuild → layout → update(SVG)
```

### 2.1 `data.json` 구성 (현재 빌드)

| 키 | 크기 | 내용 |
|---|---|---|
| `terms` | 3,474 | 노트 하나당 `{id, title, name, ko, kind, kind_label, aliases, summary, defined_in, path, status, url, links, map, html}`. `html`은 노트 본문 렌더 결과 |
| `overlay` | – | `layers` 18, `columns` 5, `edges` 414, `nodes` 114(노트 없는 맵 전용), `regions` 7, `scenarios` 40, `anchors` 37, `rules` 8, `core` 9개 영역, `declarations` |
| `cdecl` | – | `structs` 200, `opaque` 12, `private` 15, `aliases` 51, `version` |
| `symbols` | – | `{default, profiles[meta], types{profileId: {tag: {kind,size,fields}}}}` |
| `kinds`, `glossary_url` | – | 보조 |

`html`이 전체 크기의 대부분을 차지합니다. 9장 참고.

### 2.2 `model.js` `buildModel(data, additions)` 단계

함수 안에 번호 주석으로 구분돼 있습니다.

1. 노트 → 노드
2. 오버레이 노드
3. 사용자 추가(새 노드 또는 배치 덮어쓰기)
4. 앵커·그룹
5. 필드 → 부모 구조체(`IRP.AssociatedIrp.MasterIrp` → `IRP`), 열거값 → 열거형
6. 클러스터(소속 모듈·구성요소)
7. 링(user / boundary / exec / kernel)
8. 메모리 영역 슬롯
9. 간선(`flow` / `member` / `link`)
10. 선언 출처 → 헤더 상자, 10b 레이어(행) × 열(선언 수준)
11. 시나리오
12. 핵심 뷰(`core`)

반환값: `{nodes, byId, edges, regions, groups, anchors, scenarios, warnings, lookup, boxes, sources, tiers, layers, columns, glossaryUrl}`

노드 주요 필드:
- `id`, `title`, `dtype`(module/component/function/struct/field/registry/data/concept/mitigation/bugclass), `ring`, `layer`, `col`, `decl`, `box`, `cluster`, `parent`, `regions`, `core`, `degree`, `source`(glossary/overlay/user)
- `layout()`가 나중에 `x`, `y`를 붙임

간선 3종:

| type | 수(전체) | 출처 | UI에서 |
|---|---|---|---|
| `flow` | 약 415 | 오버레이 `edges` + 노트 `edges:` | 실행 흐름. 재생·처리 경로의 유일한 근거 |
| `member` | 약 1,445 | 필드 → 부모 자동 생성 | 소속. 클릭·호버 강조 시 점선 |
| `link` | 약 3,530 | 노트 본문의 `[[링크]]` | 문서 참조. 흐름 없는 노드의 "참조 관계"에 사용 |

흐름(flow) 간선에 닿는 노드는 3,490개 중 318개뿐입니다. 나머지는 클릭하면 참조 관계만 보여 줍니다.

---

## 3. 화면 구성 (DOM)

```
body
├─ header.km-top ......... 브랜드 · 검색(#km-q, #km-results) · 시나리오 select · 핵심/전체 · 초기화 · 범례 · 도움말
├─ main.km-main
│  ├─ section.km-graph ... 그래프 영역 (position: relative, 아래는 모두 absolute 오버레이)
│  │  ├─ svg#km-svg ...... 표(월드). 줌·팬 대상
│  │  ├─ .km-colhead ..... 열 머리글 (HTML, 스크롤 따라 x만 이동)
│  │  ├─ .km-legend ...... 범례 패널 (토글)
│  │  ├─ .km-caption ..... 시나리오 자막(위 가운데) + 이전/다음
│  │  ├─ .km-focusbar .... "포커스 X · N개만" + ✕ 전체로
│  │  ├─ .km-mini ........ 미니맵(오른쪽 아래, canvas)
│  │  ├─ .km-player ...... 재생 막대(아래 가운데): ⏸ ◀ 슬라이더 ▶ 단계 현재호출 ⏹
│  │  ├─ .km-zoomctl ..... − 배율 + · 전체 · →흐름
│  │  ├─ .km-add ......... 노드·연결 추가 폼(왼쪽 아래)
│  │  ├─ #km-packets ..... 재생 패킷(HTML, 동적 생성)
│  │  └─ .km-toast
│  ├─ .km-divider ........ 패널 너비 드래그
│  └─ aside.km-right
│     ├─ .km-tabs ........ 메모리 맵 | 상세 인스펙터
│     ├─ section#km-mem .. 커널 VA 메모리 맵(영역 블록·슬롯)
│     └─ section#km-pane-ins (스크롤 컨테이너)
│        ├─ #km-live ..... 재생 중 "이 단계에서 오가는 데이터" (sticky top)
│        └─ #km-detail ... 인스펙터 본문 (innerHTML로 통째로 교체)
└─ #km-help .............. 도움말 모달
```

### 3.1 SVG 레이어 순서 (`setupSvg`)

`svg > g.world` 아래:
- `g.bg`: 행 배경·링 띠
- `g.pipes`: 행 사이 파이프
- `g.bg-text`: 행 제목
- `g.cells`: 칸 → `g.items` → `g.row`(텍스트 행 노드)
- `g.heads`: 모듈·구성요소 버블 `g.node`
- `g.edges`: 간선 `path`
- `g.edge-labels`
- `g.packets`

마커는 `arrow`, `arrow-hl`, `arrow-in`, `arrow-out`, `pipe-arrow`.

### 3.2 표 배치 규칙 (`layout()`)

- **행** = `overlay.layers` 18개(예: 유저 모드 API, ntdll, syscall 경계, I/O 관리자, 메모리 관리자, 커널 코어, 드라이버·네트워크 스택 …). 링(user / boundary / exec / kernel)이 바뀌는 곳은 간격을 더 둡니다.
- **열** = 선언 공개 수준 5개(비공개 · Native API · WDK 공개 · SDK 공개 · 기타).
- **칸** = 행 × 열. 칸 안에서는 헤더 / 출처별 소제목 아래에 노드가 텍스트 행으로 쌓이고, 필드는 부모 아래로 들여 씁니다.
  - 멤버가 40개 이상인 큰 칸은 "주제 블록(family)"으로 나눠 선반식으로 채웁니다.
  - 열 너비는 그 열의 큰 칸 면적 합이 약 1.6:1이 되게 정합니다.
- 모듈·구성요소(`BUBBLE_DTYPES`)는 칸 밖, 행 머리 영역의 원형 버블(`g.node`)로 그립니다.
- 행 높이는 사용자가 드래그로 늘릴 수 있고 `localStorage`에 저장됩니다(포커스 중에는 무시).
- 좌표 단위는 월드 좌표이고, 줌·팬은 `g.world`의 transform 하나로 처리합니다.

### 3.3 요소 수 (1440×900, 측정값)

| 보기 | SVG 요소 | 행 노드 `g.row` | 버블 `g.node` | 간선 path | 칸 |
|---|---|---|---|---|---|
| 핵심 | 2,281 | 272 | 29 | 672 | 28 |
| 전체 | 19,884 | 3,380 | 110 | 5,388 | 41 |

간선 path는 모두 DOM에 있지만 기본은 `display:none`입니다. 강조(`.hl`)되거나 "→ 흐름"이 켜졌을 때만 보입니다.

---

## 4. 메인 스크립트 구조 (`kernel-map.html` 699–3418행)

IIFE 하나 안에 함수 약 200개가 있고, 구역은 `// ── 이름 ──` 주석으로 나뉩니다.

| 행 | 구역 | 주요 함수 |
|---|---|---|
| 714 | table geometry | 상수(`PAD`, `HEADW`, `ROW_H` …), `textW`(오프스크린 측정 캐시), `familyOf` |
| 845 | model | `rebuild`, `showNodes`, `isShown`, `neighborIds` |
| 899 | layout | `buildCell`, `buildHead`, `layout` |
| 1081 | drawing | `setupSvg`, `update`, `drawBackground`, `drawPipes`, `edgePath`, `renderColHead` |
| 1361 | zoom | `previewTransform`, `commitTransform`, `updateLod` |
| 1408 | highlight 집합 | `neighborhood`, `refLinks`, `refPin`, `edgesAmong` |
| 1449 | roles | `nodeRole`, `edgeRole`(call / value / create / release / pointer / dispatch) |
| 1471–1666 | 카드 · C 선언 · PDB | `buildCIndex`, `fieldDecl`, `pdbField`, `declCell`, `cdeclSection`, `pdbBlock`, `cardHtml`, `setCards`, `dataInspector` |
| 1675 | 흐름 추적 | `chainsOf`, `flowTrace`, `traceDistances`, `refTrace`, `interactionSection` |
| 1816 | hover | `hoverEnter`, `hoverLeave`, `onHover` |
| 1837 | highlight 엔진 | `indexElements`, `wantedHighlight`, `syncSet`, `refreshHighlight`, `refreshLabels`, `placeLabels` |
| 1991 | 메모리 강조 | `glowRegions`, `memChips`, `markMemNow` |
| 2032 | focus layout | `relayout`(FLIP), `setFocus`, `clearFocus`, `clearPinned` |
| 2101 | flow playback | `flowWaves`, `playFlow`(`setupWave`, `draw`, `tick`, `seek`, `setPaused`, `syncCtl`), `stopFlow` |
| 2475 | actions | `selectNode`, `expand`, `selectCell`, `selectLayer`, `focusRegion` |
| 2584 | minimap | `drawMinimap`, `updateMiniView`, `initMinimap` |
| 2662 | 카메라 | `flyTo`, `fitTransform`, `fitAll`, `fitWhole`, `setupDivider`, `setView` |
| 2750 | detail | `showDetail`, `setupMini`, `openInspector`, `showCellDetail` |
| 2891 | .sys 드라이버 인스펙터 | `showDriverInspector`(5단: 식별·레지스트리 / 공격 표면·IOCTL / 함수·구조체 / 풀·메모리 / CVE·점검) |
| 3012 | legend | `renderLegend`, `renderLegendCounts` |
| 3061 | memory map | `renderRegions` |
| 3130 | search | `setupSearch`, `renderResults` (`model.search` 사용) |
| 3177 | scenarios | `startScenario`, `showStep`, `closeScenario` |
| 3248 | add form | `setupAddForm`, `removeAddition` |
| 3331 | wiring | `setupUI`(버튼·키보드), `start`, `fromHash`, `safeStart` |

### 4.1 시작 순서

1. `start(json)`
2. `setupSvg()`
3. `rebuild(false)`: 모델 생성, 인접 목록 `adj`, 자식 목록 `kidsOf`, C 선언 인덱스, `visible` = 핵심 노드
4. `setupUI()`
5. `update()`
6. `fitAll()`
7. `#해시`가 있으면 해당 노드 `selectNode`

데이터는 `window.KERNEL_MAP_DATA`(standalone 파일)가 있으면 그것을 쓰고, 없으면 `body[data-src]`를 `fetch`합니다.

---

## 5. 전역 상태 (사실상 상태 기계)

모든 상태는 IIFE 스코프의 `var`입니다. 상태 관리 계층은 따로 없습니다.

| 변수 | 의미 | 바꾸는 곳 |
|---|---|---|
| `data`, `model`, `adj`, `kidsOf` | 데이터와 파생 인덱스 | `rebuild` |
| `visible: Set` | 핵심/전체 보기와 "이웃 펼치기"로 보이는 노드 | `setView`, `showNodes`, `expand` |
| `hiddenTypes`, `hiddenTiers` | 범례 필터 | 범례, `showNodes`(자동 해제) |
| `L` | 현재 레이아웃 결과 | `update` |
| `transform`, `committedT` | 줌 상태(진행 중 / 확정) | d3.zoom, `commitTransform` |
| `hoverState` | 호버 중인 이웃 집합 | `onHover` |
| `pinned` | 클릭 고정 강조 `{nodes, edges, primary, trail, regions, slotNodes, trace, dist, cell, layer}` | `selectNode`, `selectCell`, `selectLayer`, `focusRegion`, 시나리오, `clearPinned` |
| `selected` | 인스펙터에 열린 노드 id | `selectNode` |
| `focusSet`, `focusOwner`, `focusPrevT` | 포커스 배치(관련 노드만 다시 배치). 주인은 `"play"`, `"region"`, `"scenario"` | `setFocus`, `clearFocus` |
| `playing`, `playId`, `playEntry`, `flowCtl` | 재생 | `playFlow`, `stopFlow` |
| `scenario`, `stepIdx` | 시나리오 | `startScenario`, `closeScenario` |
| `regionFocus` | 메모리 영역 선택 | `focusRegion` |
| `symProf`, `cIndex`, `symIndex` | 심볼 프로필, C 선언 인덱스 | `buildCIndex`, `pickProfile` |

모드 사이의 배타 규칙은 각 진입 함수 맨 앞에서 명시적으로 처리합니다. 예를 들어 `selectNode`는 다음 순서로 동작합니다.

```
if (playing) stopFlow();
if (focusSet && !focusSet.has(id)) clearFocus();
if (scenario) closeScenario(true);
regionFocus = null;
```

중앙 리듀서나 전이 표는 없습니다(9장).

### 5.1 `isShown(n)`

- 포커스 중에는 `focusSet.has(id)`만 봅니다. 필터는 무시합니다.
- 평소에는 `visible`이면서 타입 필터와 열 필터에서 숨겨지지 않은 노드입니다.

레이아웃, 강조, 재생이 모두 이 함수 하나를 기준으로 합니다.

---

## 6. 렌더링·성능 설계

### 6.1 그리기

- `update()`는 `layout()`을 새로 계산한 뒤 D3 data-join(키 = id)으로 칸·행·버블·간선을 enter/update/exit 합니다.
- 보기 전환, 포커스, 이웃 펼치기, 행 높이 변경 때 호출됩니다.
- 텍스트 폭은 숨김 SVG에서 한 번 재서 캐시합니다(`textW`). 레이아웃 계산 중에는 DOM 측정을 하지 않습니다.

### 6.2 줌·팬 (`previewTransform` / `commitTransform`)

- 휠은 문서처럼 스크롤로 동작하고, Ctrl/⌘ + 휠 또는 핀치가 확대입니다.
- **제스처 중에는 `<svg>` 요소에 CSS transform만 겁니다**(compositor 전용, SVG 레이아웃·restyle 없음).
- 제스처가 130 ms 동안 멈추면 실제 `g.world` transform으로 확정합니다. 긴 제스처는 220 ms마다(요소가 9,000개 넘으면 480 ms) 중간 확정합니다.
- zoom 리스너는 transform이 걸리지 않는 부모(`.km-graph`)에 둡니다. `getScreenCTM`이 CSS transform을 포함하기 때문입니다.

### 6.3 LOD (`updateLod`)

- 배율 0.55 미만이면 `lod-0`(멀리), 이상이면 `lod-2`입니다. 클래스 하나로 CSS가 표시를 바꿉니다.
- 멀리서는 주제 블록과 행 제목이 지도 지명처럼 커지고 개별 행 텍스트는 흐려집니다.
- 글자 크기는 CSS 변수(`--efs`, `--bfs`, `--rfs`, `--lfs`, `--ffs`)로 배율의 역수를 따릅니다. 배율이 4% 이상 바뀔 때만 다시 씁니다(모든 텍스트 restyle 비용 때문).

### 6.4 강조 엔진 (증분)

- `wantedHighlight(st)`가 원하는 클래스 집합을 계산합니다: `hl`, `primary`, `trail`, `far`, 칸 `hl`/`sel`, 간선 `hl`/`near`.
- `syncSet(prev, next)`은 **바뀐 요소의 classList만** 고칩니다. 전체 selection에 `.classed(fn)`를 쓰면 모든 요소의 class 속성을 다시 써서 호버 비용 1위였기 때문입니다.
- 요소 조회는 `indexElements`가 만든 id → 요소 맵(`elNode`, `elRows`, `elCell`, `elEdge`)으로 합니다.
- 우선순위는 `hoverState || pinned`입니다. 고정 상태에서는 호버가 무시됩니다(`hoverEnter`).
- 간선 라벨은 `placeLabels`가 선 위에서 다른 라벨·이름과 겹치지 않는 자리를 해석적으로(월드 좌표, DOM 측정 없이) 찾고, 자리가 없으면 숨깁니다.

### 6.5 재생 패킷

- 패킷은 SVG가 아니라 `#km-packets` 안의 HTML 요소이고 `translate3d`로 움직입니다.
- 경로 좌표는 임시 `<path>`의 `getPointAtLength`로 구합니다.
- 프레임 루프는 `requestAnimationFrame` 하나(`tick`)이고, 시계는 `st = {wi, phase, t, prog, paused}`입니다. 단계는 `wait → fly → gap → … → done → 반복`으로 진행됩니다.

---

## 7. 상호작용 흐름

### 7.1 노드 클릭 (`selectNode(id, fly)`)

1. 재생·포커스·시나리오 정리(5장)
2. `flowTrace(id)`
   - **흐름 있음**: 상류 → 하류 체인 전체를 `pinned = {trace: true, dist}`로 고정합니다. 거리 2 이상은 `far`로 흐리게, 선택 노드에 닿는 간선은 `near`로 라벨을 붙입니다.
   - **흐름 없음**: `refPin`으로 link/member 관계 상위 18개를 고정합니다. 순위는 보이는 노드, 흐름 차수, 차수 순입니다.
3. `refreshHighlight()`
4. 인스펙터: 드라이버면 `showDriverInspector`, 아니면 `showDetail`
5. 노드가 숨겨져 있으면 `showNodes` + `update()`로 꺼냅니다.

빈 곳 클릭이나 `Esc`는 `clearPinned(true)`를 부릅니다. 같은 노드를 380 ms 안에 다시 누르면 `expand`(이웃 펼치기)입니다. 다시 그리면서 네이티브 dblclick이 사라지므로 수동으로 판정합니다.

### 7.2 흐름 추적 (`flowTrace`)

- 선택 노드에서 `flow` 간선만 따라 out(하류)·in(상류) 두 방향으로 DFS합니다.
- **시나리오 체인 제약**: 간선마다 "양 끝이 같이 나오는 시나리오 집합"(`chainsOf`)이 있습니다. 한 체인으로 들어온 경로는 다른 체인 간선으로 넘어가지 않습니다. 예를 들어 `DeviceIoControl → ntdll.dll`로 들어온 경로가 `ntdll → NtOpenKey`로 새지 않습니다.
- **모듈·구성요소 간선 제한**: 모듈이나 구성요소에서 나가는 정적 관계("advapi32가 Reg*를 전달")는 선택 노드 바로 옆이거나 시나리오가 그 경로에 둘 때만 따라갑니다.

### 7.3 재생 순서 (`flowWaves`)

- 순환이 있으므로(완료 루틴 → 호출자) DFS로 순환을 닫는 간선을 표시하고, 나머지 DAG에서 최장 경로 깊이를 구합니다.
- **동기 호출 = 한 단계에 하나**: 깊이 우선, 피호출자를 차례로 실행합니다.
- **서로 다른 호출자 = 별개 진입 경로**: 경로마다 따로, 먼 경로(유저 모드 API)부터 재생합니다.
  - 이후 공통 구간은 `이후는 X에서 앞 경로와 같음`으로 처리합니다.
  - 선택 노드 이후는 한 번만 재생합니다.
- **한 노드의 데이터 관계**(인자, 구조체 필드)만 같은 단계에 함께 보냅니다.
- 다른 긴 체인을 요약한 "논리 경로" 간선은 켜 두기만 하고 패킷을 보내지 않습니다.
- 반환: `{waves[], level, base, entries}`. `level`은 인스펙터 미니 도식의 행에도 씁니다.

### 7.4 재생 (`playFlow`)

1. 관련 노드로 `setFocus(…, "play")`: 같은 행×열 구조를 다시 계산하고, FLIP으로 노드를 원래 화면 위치에서 새 위치로 0.62초 동안 옮깁니다.
2. 단계마다 `setupWave(i)`:
   - 간선 `.flowing.in/out` 표시, 미니 도식 동기화, 라벨은 지금 보내는 간선만
   - 인스펙터 `.fm-cap` 자막
   - 패킷 생성. 역할별로 모양이 다릅니다: call = 점 + 꼬리, value = 이름표, create = 커짐, release = 사라짐, pointer = 선 그리기, dispatch = ƒ
   - `setCards(…, "play")`: 그 단계 구조체를 `#km-live`에 최대 3개
   - `markMemNow`: 메모리 맵의 해당 영역 강조
   - `syncCtl()`: 재생 막대(`.km-player`) 갱신
3. 조작: `Space` 일시정지, `←` `→` 또는 ◀ ▶ 단계 이동, 슬라이더 `seek(i)`, ⏹ `stopFlow()`.
4. `stopFlow()`: 패킷·표시 제거, `#km-live`와 재생 막대 숨김, 포커스 해제(`keepFocus`가 아니면).

### 7.5 포커스 배치 (`relayout`)

- 재생, 메모리 영역 클릭, 시나리오가 같은 메커니즘을 씁니다.
- 들어갈 때는 압축된 표가 화면에 맞도록 카메라를 맞추고, 나갈 때는 들어가기 전 카메라(`focusPrevT`)로 돌아갑니다.
- 포커스 중에는 미니맵을 숨깁니다(작은 표를 가리지 않도록).

### 7.6 시나리오

- `overlay.scenarios` 40개입니다. 각 단계는 `{nodes, regions, text, source, quote}`입니다.
- 상단 자막에 설명·출처 링크·원문 인용을 보여 주고, `←` `→`로 이동합니다. 포커스 주인은 `"scenario"`입니다.

### 7.7 검색

- `model.search`는 제목, 별칭, 한국어명, 요약, `defined_in`을 순위로 검색합니다.
- 심볼 이름(`_IRP`, `PIRP`, `nt!_IRP`)은 `symIndex`로 해석합니다.
- `Enter`로 첫 결과를 `selectNode`합니다. `/`로 검색창에 포커스합니다.

---

## 8. 인스펙터

`showDetail(n)`이 HTML 문자열을 만들어 `#km-detail.innerHTML`을 통째로 바꾸고, 그 뒤 이벤트를 다시 연결합니다. 섹션 순서는 다음과 같습니다.

1. 제목, 한국어명, 배지(타입 · 링 · 클러스터 · 선언 출처 · 확인 상태)
2. **⇄ 처리 경로 · 상호작용** (`interactionSection`)
   - 흐름이 있으면 선택 노드 기준 단계별 미니 SVG 도식, 진입 경로 버튼, `▶ 재생`, 역할 범례, 확대 버튼
   - 흐름이 없으면 "참조 관계" 도식(가리키는 쪽 / 가리켜지는 쪽, 최대 24개)과 "실행 순서 아님" 안내
   - 도식은 인스펙터 폭에 맞춰 줄바꿈하고, 높이 조절·Ctrl+휠 확대를 지원합니다(`setupMini`, 설정 저장)
3. 요약
4. **▤ 담는 데이터** (`dataInspector`): 필드 표. 형식은 헤더 선언(`fieldDecl`), 없으면 PDB(`pdbField`, 오프셋 포함)
5. **C 선언** (`cdeclSection`)
   - `decl`이면 헤더 typedef 원문. 노트가 있는 필드명은 링크입니다.
   - `opaque`(포인터만 공개)와 `private`(헤더 없음)이면 PDB 레이아웃(`pdbBlock`)을 보여 줍니다. dt 스타일이고 이름 열은 최대 22자입니다. 프로필이 여러 개면 `select`가 생기고, 빌드·GUID·age·출처를 표시합니다.
   - 심볼 `dt nt!_X` 복사 버튼
6. 정의·위치, 분류, 메모리 칩, 별칭
7. 나가는 흐름 / 들어오는 흐름 / 노트 링크 칩
8. 노트 본문 HTML
9. 동작: 이웃 펼치기, 용어집 열기, 노트로 복사(맵 전용 노드), 내 추가 삭제

`#km-live`는 인스펙터 스크롤 컨테이너 안에서 `position: sticky; top: 0`으로 붙고, 재생 중에만 보입니다. 메모리 맵 탭이 열려 있으면 인스펙터 탭으로 전환합니다.

---

## 9. 알려진 약점·검토 포인트

검토자가 판단해 주었으면 하는 부분입니다. 괄호는 현재 상태입니다.

### 9.1 구조

1. **단일 IIFE 3,400행, 전역 가변 상태 약 40개.**
   - 모드(호버 / 고정 / 포커스 / 재생 / 시나리오 / 메모리 영역) 사이의 전이가 진입 함수마다 흩어진 `stopFlow()` / `clearFocus()` / `closeScenario()` 호출로 처리됩니다.
   - 실제로 "클릭 시 고정이 풀린다"는 버그가 이 구조에서 나왔습니다(흐름 없는 노드에서 `pinned.edges`를 비우고 있었음).
   - 질문: 명시적 상태 기계(모드 하나 + 전이 표)나 작은 store로 바꿀 가치가 있는가?
2. **인스펙터가 문자열 조립 + `innerHTML` 교체 + 사후 이벤트 연결.**
   - 이스케이프는 `esc()`로 일관되게 하지만, 노트 `html`은 빌드 결과를 그대로 넣습니다(작성자를 신뢰하는 전제).
   - 섹션 하나만 바꿀 때도 전체를 다시 만듭니다. 예: 심볼 프로필을 바꾸면 `showDetail(n)`을 다시 부릅니다.
3. **모델과 뷰의 경계.**
   - `model.js`는 순수하고 테스트되지만, 흐름 추적·재생 순서(`flowTrace`, `flowWaves`, `chainsOf`)는 뷰 파일 안에 있어 테스트가 없습니다.
   - 이것들은 DOM과 무관하므로 `model.js`로 옮길 수 있습니다.
4. **남은 죽은 코드.**
   - 그래프 위 카드는 제거했지만 `cards` 배열, `cardLayer()`, `positionCards()`(줌마다 호출되지만 빈 배열)가 남아 있습니다.
   - `.km-card` 일부 CSS와 `#km-cards` 스타일도 그대로입니다.

### 9.2 렌더링·성능

5. **전체 보기 SVG 요소 약 2만 개.**
   - CSS transform 미리보기, 증분 강조, LOD로 버티지만 저사양에서는 확대·축소 확정 시점에 끊김이 있습니다.
   - 검토 질문: 행 텍스트를 Canvas로, 간선만 SVG로? 칸 단위 가상화(화면 밖 칸은 DOM 제거)?
6. **간선 5,388개를 항상 DOM에 둠**(숨김). 강조할 때만 필요한 간선은 그때 만드는 편이 나을 수 있습니다.
7. **`data.json` 7 MB를 한 번에 로드.**
   - 대부분 노트 본문 `html`입니다.
   - 본문은 인스펙터를 열 때만 필요하므로 분리하거나 지연 로드할 수 있습니다.

### 9.3 UX

8. **그래프 위 오버레이가 많음**: 포커스 막대, 시나리오 자막, 미니맵, 재생 막대, 확대 컨트롤, 추가 폼, 범례. 좁은 화면에서는 위치 규칙(`@media max-width: 900px`)이 일부만 있습니다.
9. **재생 패킷 이름표가 여전히 노드 이름을 가릴 수 있음**(최대 폭 120px로 줄임). 아이콘만 남기고 이름은 재생 막대에만 둘지 판단이 필요합니다.
10. **흐름 없는 노드의 "참조 관계"**(link/member)는 실행 의미가 없습니다. 상위 18개 / 24개라는 상한과 순위 기준이 적절한가?
11. **접근성**: SVG는 `role="img"` 하나이고, 노드를 키보드로 이동할 수 없습니다. 검색과 단축키만 키보드로 됩니다.

### 9.4 데이터 표현

12. **객체·변수·설정값의 흐름**: 현재는 흐름 간선에 노드로 섞여 있습니다. 대안 설계(구현 안 함):
    - 객체를 경로의 노드가 아니라 단계에 붙는 상태 배지(생성 / 참조 +1 / 핸들 / 해제)로 다루기
    - 객체 중심 수명 주기 모드
    - 사용처를 생성 / 읽기 / 수정 / 해제로 묶은 표
13. **헤더 시그니처에서 뽑을 수 있는 "함수 → 인자 구조체" 관계 1,270개**를 별도 간선 유형("선언 참조")으로 넣을지. 넣으면 간선 수가 약 1.2배로 늘어납니다.

### 9.5 테스트

14. **UI 회귀 테스트가 없음.**
    - `node --test tools/test/*.cjs`(31개)는 모델과 standalone만 검사하고, Ruby 테스트(46개)는 빌드 플러그인만 검사합니다.
    - 화면 검증은 매번 Playwright 스크립트를 임시로 써서 했고, 저장소에 없습니다.

---

## 10. 저장소 밖 상태 (`localStorage` 키)

| 키 | 내용 |
|---|---|
| `kernel-map.additions.v1` | 사용자가 추가한 노드·간선·배치 덮어쓰기 |
| `kernel-map.rowh.v1` | 행 높이 |
| `kernel-map.panel.v1` | 오른쪽 패널 너비 |
| `kernel-map.mini.v1` | 인스펙터 미니 도식 높이·배율 |
| `km-symprof` | 선택한 PDB 심볼 프로필 id |

## 11. 키보드

| 키 | 동작 |
|---|---|
| `/` | 검색 |
| `Esc` | 고정·인스펙터 해제, 도움말 닫기 |
| `Space` | 재생 일시정지 / 계속 |
| `←` `→` | 재생 단계 이동, 재생이 아니면 시나리오 단계 이동 |
| `+` `-` `0` | 확대, 축소, 전체 맞춤 |
