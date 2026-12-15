# Windows Kernel Map 검토와 업데이트 순서

> **2026-12-15 P0·P1 반영 결과**　아래 진단과 캡처는 수정 전 기준이다. 수정 후 모델은 핵심 301개를 그대로 유지한다. 주요 변경은 [현재 작성 규칙](README.md#메모리-관계와-수명)과 [빌드 검사](../../tools/check-kernel-map.cjs)에서 확인할 수 있다.
>
> - 요청 코드와 디스패치 배열을 분리하고 9쌍의 출처를 복구했다. 잘못된 요청 코드 간선을 기존의 올바른 쌍과 합쳐 흐름은 414개다. 출처가 달린 흐름은 330개다.
> - 근거와 조건이 있는 메모리 관계 46개를 추가했다. 직접 연결은 134개, 부모 저장 위치까지 포함한 고유 노드는 364개다. 실측 주소나 확정된 할당 수를 의미하지 않는다.
> - 7개 시나리오 54단계에 상태를 지정했다. 전체 310단계 중 289단계에 출처가 있고 130단계에서 상태 또는 관련 영역을 표시한다. 나머지 180단계의 메모리 관련성은 개별 검토가 필요하다.
> - P2 이후 UI 재구성과 렌더링 최적화는 남아 있다. 이 문서 끝의 계산 예제는 이전 모델용이다. 현재 수치는 `node tools/check-kernel-map.cjs _site`로 재현한다.

2026-12-15 · main `be005ef` · [기존 UI 구조](UI-ARCHITECTURE.md) · [두 가지 개선 시안과 실측 화면](review/index.html)

**첫 업데이트의 목표는 사용자가 한 필드를 선택했을 때 어디에 저장되고, 무엇을 가리키며, 어떤 조건에서 그렇게 되는지 한 화면에서 읽게 하는 것이다.** 기존 표는 헤더와 서브시스템별로 찾기에 유용하다. 기본 화면은 주제 탐색에 맞추고, 현재 표는 정밀 조회용으로 유지하는 편이 좋다.

## 1. 지금 어떻게 동작하는가

| 구간 | 현재 구조 | 유지할 점과 개선할 점 |
|---|---|---|
| 생성 | [glossary.rb](../../_plugins/glossary.rb#L395)가 용어집, [YAML](../../_data/kernel_map.yml#L920), WDK 선언, PDB 프로필을 합쳐 `data.json` 생성 | 정적 사이트와 오프라인 단일 파일 유지. 검토 상태와 관계별 출처도 생성 시 검사 |
| 모델 | [buildModel](../../assets/kernel-map/model.js#L128)이 이름·별칭을 해석하고 노드, 소속, 메모리 연결, 간선, 시나리오를 구성 | DOM과 분리된 모델 유지. 위치 판정과 흐름 계산도 이 계층에서 테스트 |
| 탐색 | [kernel-map.html](../../kernel-map.html#L699)의 D3 SVG에 단계 18행 × 선언 수준 5열을 정의. 현재 17행에 데이터가 있음 | 행은 서브시스템, 열은 선언 출처다. 위에서 아래로 나열된 순서가 실제 실행 순서를 보장하지 않음 |
| 메모리 | [영역 렌더링](../../kernel-map.html#L3062)이 우측에 7개 영역, 33개 예시 슬롯을 표시. 메모리와 상세 탭은 한 번에 하나만 보임 | x64 48비트 가정의 개념도. 실제 컴퓨터의 주소, 사용량, 점유율을 측정한 화면이 아님 |
| 경로 | [흐름 추적](../../kernel-map.html#L1675)은 그래프에서 경로를 계산. [시나리오](../../kernel-map.html#L3204)는 저자가 작성한 단계를 표시 | 두 방식에 각각 ‘관계에서 추정한 경로’, ‘문서 기반 단계’ 표기. 후자는 출처 유무도 표시 |

## 2. 빌드 데이터를 다시 센 결과

| 지표 | 실측 | 읽는 법 |
|---|---:|---|
| 전체 / 핵심 노드 | 3,490 / 301 | 용어집 3,474개와 맵 전용 16개. YAML 노드 정의 114개 중 상당수는 기존 용어의 배치를 보완 |
| 용어집 검토 상태 | 초안 3,474 / 확인 0 | 모든 노트의 배지가 같아 신뢰도 구분이 안 됨. 초안이 곧 오류라는 뜻은 아님 |
| 흐름 / 멤버 / 문서 참조 간선 | 415 / 1,443 / 3,530 | 흐름 간선 중 `ref`가 남은 것은 320개. 별도 노트나 단계에 근거가 있을 수 있음 |
| 흐름과 연결된 노드 | 318 / 3,490 (9.1%) | 함수만 보면 194 / 1,471 (13.2%). 모든 필드에 호출 관계를 붙일 필요는 없음 |
| 간선이 전혀 없는 노드 | 474개, 모두 함수 | 함수의 32.2%. Executive 지원 199개, I/O 119개. 핵심에도 `InsertHeadList` 1개 포함 |
| 메모리 직접 연결 | 121 / 3,490 (3.5%) | 슬롯·명시 지정·모듈 자동 분류를 합친 고유 노드 수. 구조체는 30 / 206, 모듈은 56 / 63. 직접 연결이 곧 할당 근거는 아님 |
| 시나리오 | 40개, 310단계 | 284단계에 `source`와 `quote`가 함께 있음. `ioctl`, `registry`, `driverload`, `dpc`의 26단계에는 둘 다 없음 |
| 영역 강조가 가능한 단계 | 105 / 310 (33.9%) | 직접 지정 21단계 + 노드에서 보완 84단계. 나머지 205단계에는 현재 규칙으로 표시할 영역이 없음 |
| 버전 범위 | WDK·SDK 10.0.26100.6584, PDB 프로필 1개 `ntkrnlmp-26100.10248` | 헤더와 심볼은 제공하는 정보가 다름. 레이아웃에는 적용 빌드를 항상 표시 |

### 영역별 상세

| 영역 | 직접 연결 | 부모에서만 얻는 필드 | 슬롯 중 설명 전용 |
|---|---:|---:|---:|
| User VA | 14 | 0 | 0 / 4 |
| Non-Paged Pool | 28 | 103 | 0 / 8 |
| Paged Pool | 19 | 0 | 1 / 5 |
| Registry Hive Mapping | 9 | 7 | 0 / 5 |
| System PTEs & Kernel Stack | 6 | 1 | 0 / 4 |
| Session Space | 2 | 0 | 2 / 4 |
| System Images | 55 | 0 | 0 / 3 |

한 노드가 여러 영역에 연결될 수 있다. 직접 연결 수를 합한 133건에는 두 영역에 속한 노드 12개가 중복된다. 부모에서 얻는 111개는 현재 `regionsOf`의 1단계 보완 규칙을 적용한 후보 수다. 이 숫자를 검증된 배치 건수로 사용하면 안 된다.

## 3. 데이터에서 먼저 고칠 문제

### P0 · 같은 이름의 필드가 다른 구조체로 연결된다

[YAML 503행](../../_data/kernel_map.yml#L503)의 ‘요청 종류’가 짧은 이름 `MajorFunction`을 사용해 `DRIVER_OBJECT`의 디스패치 배열로 연결된다. [585행](../../_data/kernel_map.yml#L585)에는 올바른 필드로 향하는 별도의 간선도 있다. 두 노드는 모두 존재해 경고가 없다.

- [IO_STACK_LOCATION](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location)의 `MajorFunction`은 요청 종류를 나타내는 `UCHAR`다. 503행의 대상은 `IO_STACK_LOCATION.MajorFunction`으로 수정하고 585행과 근거를 통합한다.
- [DRIVER_OBJECT](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_driver_object)의 `MajorFunction[]`은 디스패치 함수 포인터 배열이다. 기존 노트의 식별자는 유지하고 정규화된 별칭을 추가한다.
- 표시명과 참조 ID를 분리한다. 필드 간선을 만들 때 소유 타입을 검사하고 모호한 단축 이름은 검토 대상으로 보고한다.

### P0 · 중복 제거 과정에서 근거가 사라진다

[addEdge](../../assets/kernel-map/model.js#L346)는 방향을 포함한 출발·도착 쌍만 비교해 먼저 들어온 흐름을 남긴다. 오버레이 414건 중 **9쌍은 나중 항목에 문서 경로가 있으나 최종 간선에서 사라졌다.** 예를 들어 `IoCreateDevice → DEVICE_OBJECT`와 `IoCompleteRequest → IRP`가 해당한다.

같은 관계라면 출처 목록을 합치고, 같은 두 노드라도 역할·조건이 다르면 독립된 사실로 보존한다. 특히 ‘상태 기록’과 ‘반환’을 자동으로 하나로 합치지 않는다. [핵심 노드 선정](../../assets/kernel-map/model.js#L520)이 지금은 `!e.ref`에 의존하므로 출처를 복구하기 전에 `core` 표시를 독립시킨다. 전후 핵심 노드 ID 차이도 검사한다.

### P0 · 하나의 영역 목록에 저장, 참조, 사용이 섞인다

[모델](../../assets/kernel-map/model.js#L302)은 슬롯에 나온 노드를 모두 영역에 추가한다. [재생 카드](../../kernel-map.html#L2009)는 부모 위치까지 보완하지만 [영역 클릭](../../kernel-map.html#L2571), [상세](../../kernel-map.html#L2782), [시나리오](../../kernel-map.html#L3213)는 직접 연결만 읽는다. 예컨대 `IRP.Cancel`은 부모가 가진 영역을 카드에서 얻을 수 있으나 직접 필터에서는 빠진다.

| 현재 예시 | 바꿀 표현 |
|---|---|
| `IRP.UserBuffer`가 User VA 한 곳에만 표시됨 | [IRP 필드](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)는 IRP 안에 저장된다. [IRP 할당](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocateirp)과 [METHOD_NEITHER의 출력 주소](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/buffer-descriptions-for-i-o-control-codes)를 각각 ‘저장’과 ‘가리킴’으로 표시 |
| `UNICODE_STRING.Buffer` 예시가 구조체 전체를 Paged Pool로 연결 | [Buffer는 문자열을 참조하는 포인터](https://learn.microsoft.com/en-us/windows/win32/api/ntdef/ns-ntdef-_unicode_string)다. 특정 버퍼의 할당 예시에만 조건을 붙이고 구조체 전체의 위치는 별도 판정 |
| `_KTHREAD`와 `MmMapIoSpace`가 같은 PTE 영역의 거주 노드처럼 보임 | 스택을 참조하는 객체, 매핑을 만드는 함수, 만들어진 매핑을 구분 |
| ‘Windows 8부터 기본 비페이지 풀은 Nx’라고 단정 | [Microsoft의 풀 타입 설명](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/nx-and-execute-pool-types)에 따라 Windows 8에서 도입된 NX 옵션, 기존 타입과 API별 기본값을 구분. 상주 조건도 특정 풀로만 한정하지 않음 |

관계마다 `subjectId, relation, targetId, condition, source, build, reviewStatus`를 둔다. 예를 들어 `IRP.UserBuffer → 저장됨 → IRP 내부`와 `IRP.UserBuffer → 가리킴 → 사용자 출력 버퍼`를 따로 기록한다. 타입의 예시와 실행 중 객체의 위치도 구분한다. 기존 `memory`는 우선 ‘관련 영역’으로 읽고 검토한 관계만 더 구체적으로 표시한다.

### P1 · 호출 순서처럼 보이는 정적 관계

[상세 패널](../../kernel-map.html#L2760)은 `link`만 제외한다. 실제 IRP의 ‘나가는 흐름’ 24개 중 22개가 소속 관계다. 필드 표로 옮기고 흐름에는 `flow`만 남긴다. 이때도 [edgeRole](../../kernel-map.html#L1459)이 라벨 정규식과 노드 종류로 추측한 역할, [chainsOf](../../kernel-map.html#L1675)가 두 노드의 시나리오 동시 등장으로 추측한 연결은 구분해야 한다. 저자가 순서를 확인한 단계에만 명시적 간선 ID를 부여한다.

## 4. 화면은 어떻게 바꿀까

| 실제로 확인한 장면 | 권장 변경 | 확인 기준 |
|---|---|---|
| [데스크톱 첫 화면](review/desktop.png)에서 배율 42%. [55% 미만 스타일](../../kernel-map.html#L156)이 일반 행 이름을 감추고 점만 보여 줌. WDK 한 열에 3,122개가 몰림 | 낮은 배율에는 ‘I/O 관리자 · IRP · IoCallDriver’처럼 대표 이름 2~3개와 개수를 표시한다. 셀 선택 시 목록을 열고 확대하면 원래 표를 보여 준다. 첫 행에는 열 머리글 높이만큼 여백을 둔다 | 1440×900에서 첫 행과 대표 용어를 확대 없이 읽을 수 있음 |
| 폭 432px 패널의 주소 개요 막대가 사용자 영역을 제외한 6개 이름을 모두 자름. YAML에서 별도 프로세스 문맥으로 설명하는 하이브까지 커널 구간에 포함 | 주소 축은 사용자 VA / 비정규 구간 / 커널 VA만 표시한다. 아래에 풀·이미지·매핑을 목록으로 배치하고 프로세스·세션 조건은 배지로 둔다. 영역 숫자에는 ‘연결 노드’ 단위를 붙인다 | 같은 이름이 ‘System…’으로 두 번 보이지 않고, 막대 너비로 풀 크기를 오해할 여지가 사라짐 |
| [IRP 선택](review/irp.png) 시 진입 경로 7개와 도식이 요약보다 위에 있고, 재생 중 현재 영역 표시는 숨은 메모리 탭에서 갱신됨 | 제목 → 한 줄 정의 → 저장 위치·참조 대상·조건 → 현재 단계 → 필드/근거 순서. 상세 상단에 공통 메모리 요약을 고정하고 전체 경로는 펼침으로 둔다. 기본은 선택점과 앞뒤 한 단계만 표시 | 탭을 바꾸지 않고 현재 위치와 조건을 읽고 필요할 때 전체 경로로 확장 가능 |
| [모바일 첫 화면](review/mobile.png)에서 상단 너비 661px, 실제 폭 390px. 미니맵 216×249가 그래프 390×488의 28%를 차지 | 첫 줄에 검색·보기 메뉴, 둘째 줄에 시나리오 선택. 미니맵과 추가 폼은 기본 접기. 모바일에서 검색 결과와 영역별 목록을 기본 탐색 수단으로 제공 | 390px에서 가로 잘림 없이 초기화·보기·도움말 도달 가능 |
| [모바일 첫 단계](review/step.png)에서 `ZwCreateSection`의 세로 범위 420~431px가 자막 302~481px에 완전히 가림 | 자막과 조작부에 별도 레이아웃 공간을 배정한다. 남은 그래프 영역 기준으로 카메라를 맞춘다 | 현재 노드와 자막 경계가 7단계 모두 겹치지 않음 |

키보드로도 영역과 슬롯을 탐색할 수 있도록 카드 전체의 `role=button`과 내부 버튼을 분리한다. 이름만 있는 `span` 슬롯은 실제 버튼으로 바꾼다. SVG 전체에 수천 개의 탭 정지점을 만들지 않고, 검색·목록에서 방향키와 Enter로 같은 선택을 제공한다. 색 외에 ‘저장’, ‘참조’, ‘매핑’, ‘해제’를 글자로 남긴다.

### 추천하는 첫 시나리오

[섹션 객체와 뷰](../../_data/kernel_map.yml#L1642)는 7단계 모두 출처가 있지만 영역 강조는 0단계다. 이 사례부터 각 단계에 `변화 없음 / 매핑 생성 / 유지 / 해제 / 미확인`을 구분해 기록한다. 3단계에서 [대상 프로세스에 뷰를 매핑](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwmapviewofsection)하고, 6단계 핸들 닫기 후에도 [기존 뷰는 유지](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/managing-memory-sections)되며 7단계에 사라진다. 모든 단계에 임의의 영역을 채우는 방식은 피한다. [시안에서 직접 비교](review/index.html)할 수 있다.

## 5. 구현 순서와 완료 기준

| 순서 | 작업 단위 | 다음 단계로 넘어가는 기준 |
|---|---|---|
| 1 · 데이터 정정 | `MajorFunction` 소유 타입 수정, 9쌍 근거 보존, `member` 분리, 풀 설명 수정. 핵심 선정과 출처 분리 | 잘못된 소유 관계 0건, 9개 후속 근거 보존, IRP 흐름 목록의 멤버 0건. 핵심 목록 변경은 근거 기록 |
| 2 · 메모리 모델 | 위치·참조·매핑 조회 함수 하나를 모델에 두고 카드, 필터, 영역 개수, 시나리오가 같은 결과를 사용. IRP·MDL·섹션부터 적용 | `IRP.UserBuffer`의 두 관계가 동시에 보임. 부모로부터 얻는 위치는 ‘상속’으로 분리. 섹션 시나리오에서 핸들과 뷰 상태가 독립적 |
| 3 · 화면과 상태 | `flowTrace`, `chainsOf`, `flowWaves`를 순수 함수로 추출. 탐색·영역·재생·시나리오 모드와 선택 ID, 호버, 패널, 카메라를 분리. 인스펙터는 섹션별 갱신 | 영역 선택 → 재생 → 시나리오 → 종료 시 이전 타이머와 강조가 남지 않음. 프로필 변경 시 선택과 스크롤 유지. 위 화면 크기 2종의 회귀 테스트 통과 |
| 4 · 렌더링과 로딩 | 숨긴 간선을 필요할 때만 SVG로 생성하고 온라인 본문은 지연 로드. 오프라인 번들에는 본문 포함. 이후 화면 밖 셀 생략 검토 | 기본 숨은 간선 DOM 0개, 온라인·오프라인의 상세 본문 동일. 동일 기기에서 첫 표시 시간과 줌 지연을 전후 비교 |
| 5 · 콘텐츠 확대 | 출처 없는 26단계부터 검토. 고립 함수는 핵심 및 사용 빈도가 높은 주제부터 연결. 헤더에서 얻은 인자 타입은 ‘선언 참조’로 분리 | 새 단계마다 출처 또는 미검증 사유 존재. 검토한 노트만 `checked`. 프로필 추가 시 빌드별 타입 매칭과 미지원 상태 검사 |

**성능 판단 근거.** 전체 보기에서 SVG 하위 요소 19,884개 중 간선 경로 5,388개가 기본 상태에 모두 숨겨져 있었다. 본문을 제외해 본 직렬화 실험에서는 JSON이 7.22 MB에서 2.77 MB로, gzip 기준 약 813 KB에서 389 KB로 줄었다. 이는 분리 시 예상 크기다. 실제 전송 속도와 프레임 지연은 별도 측정이 필요하다. 기존 D3와 정적 빌드를 유지하면서 이 두 비용부터 줄이고 Canvas 전환은 그 결과로 결정한다.

## 재현 방법과 한계

- 2026-12-15 로컬 Jekyll 빌드 성공. Ruby 3.3.13, Node 26.14.0. `ruby tools/test/glossary_test.rb` 46개, `node --test tools/test/*.cjs` 31개 통과. 용어집 미해결 대상 0개, 모델 경고 0개. 두 검사 모두 의미상의 정확성을 보장하지 않는다.
- `bundle exec jekyll build` 실행 후 아래 코드를 저장소 루트에서 Node로 실행하면 주요 수치를 다시 셀 수 있다. 사용자 추가 데이터는 제외했다.
- Playwright에서 로컬 빌드의 첫 화면, 전체 보기, IRP 선택·재생과 모바일 첫 화면·섹션 첫 단계를 확인했다. 시안은 별도 HTML에 두 예시를 담았다. 실제 Windows 메모리 덤프, 모든 노트의 사실관계, 전 시나리오의 실행 순서, 모든 브라우저의 동작은 검증 범위 밖이다. Microsoft Learn 링크는 검토일에 확인한 사례별 근거다.

```js
const data = require('./_site/assets/kernel-map/data.json')
const m = require('./assets/kernel-map/model.js').buildModel(data)
const flow = m.edges.filter(e => e.type === 'flow')
const steps = m.scenarios.flatMap(s => s.steps)
const direct = n => n.regions.length > 0
const pairs = Object.groupBy(data.overlay.edges, ([a,b]) =>
  JSON.stringify([m.lookup.resolve(a), m.lookup.resolve(b)]))
console.log({
  nodes: m.nodes.length,
  direct: m.nodes.filter(direct).length,
  parentOnly: m.nodes.filter(n => !direct(n) && m.byId[n.parent]?.regions.length).length,
  isolated: m.nodes.filter(n => !n.degree).length,
  flowNodes: new Set(flow.flatMap(e => [e.source, e.target])).size,
  lostRefs: Object.values(pairs).filter(rows => rows.some(r => r[3]) &&
    !flow.some(e => e.source === m.lookup.resolve(rows[0][0]) &&
      e.target === m.lookup.resolve(rows[0][1]) && e.ref)).length,
  steps: steps.length,
  noHighlight: steps.filter(s => !s.regions.length &&
    !s.nodes.some(id => direct(m.byId[id]))).length,
  noSource: steps.filter(s => !s.source).length
})
```
