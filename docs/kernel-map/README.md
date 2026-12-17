# Windows Kernel Map

Windows 커널 공부 노트(`_glossary/`)를 **유저/커널 계층 그래프**와 **커널 가상 주소 공간 메모리 맵**으로 보는 인터랙티브 뷰어입니다.

- 뷰어: <https://wookooner.github.io/kernel-map/view/>
- 단일 파일(오프라인): <https://wookooner.github.io/kernel-map/standalone.html>
- 추적 뷰어(흐름·수명·입력·경계): <https://wookooner.github.io/kernel-map/trace/>
- 소개 탭: `_tabs/kernel-map.md` → `/kernel-map/`

2026-12-15 P1 빌드에는 노드 3,491개, 정의된 층 18개, 열 5개, 메모리 영역 7개, 시나리오 40개가 있습니다. 핵심 보기는 301개입니다.

---

## 1. 화면 구성

```
┌ 상단: 검색 · 시나리오 선택 · 핵심/전체 · 초기화 · 범례 · 도움말 ─────────────────────┐
│ 열 머리: 비공개·내부 | Native API | WDK 공개 | SDK 공개 | 레지스트리·CPU·샘플·개념 │ 메모리 맵 │
├──────────────────────────────────────────────────────────────────┤ (KVA)     │
│ RING 3   유저 모드 · 앱 / Win32 API                                │ 또는      │
│          ntdll · 시스템 콜 스텁                                     │ 상세       │
│ SYSCALL  syscall 경계                                              │ 인스펙터   │
│ EXEC     객체·보안 / I/O / 메모리 / 구성 관리자 / 프로세스 / Ex·Rtl …  │           │
│ RING 0   커널 코어 · IRQL · DPC / 드라이버 · 네트워크 / 보호 기법 …     │           │
└──────────────────────────────────────────────────────────────────┴───────────┘
```

- **행(층)**: 실행 계층입니다. 위에서 아래로 유저 모드 → syscall 경계 → Executive 관리자 → 커널 코어 순서입니다. 왼쪽 띠에 RING 3 / SYSCALL / EXEC / RING 0이 표시됩니다.
- **열**: 그 심볼이 *어디에 선언돼 있는지*(공개 수준)입니다. 칸 안에서는 헤더별로 묶입니다(`wdm.h`, `ntifs.h` …). 필드는 부모 구조체 아래에 들여 씁니다.
- **행 머리 버블**: 모듈·드라이버·커널 구성요소(`ntoskrnl.exe`, `afd.sys`, `I/O Manager` …).
- **오른쪽 패널**: `메모리 맵`(커널 VA 영역과 슬롯)과 `상세 인스펙터`(선택한 노드의 설명·처리 경로·C 선언).

## 2. 사용법

| 동작 | 결과 |
|---|---|
| 노드에 마우스 올리기 | 들어오고 나가는 연결만 강조 |
| 노드 클릭 | 연결 강조를 고정하고 인스펙터를 엶. `Esc`나 빈 곳 클릭으로 해제. 흐름이 없는 노드는 문서 링크·소속 관계 중 상위 18개를 선으로 고정하고, 인스펙터에 `참조 관계` 도식을 띄움(실행 순서 아님) |
| 검색 (`/`) | 제목·한국어 이름·별칭·**심볼 이름**으로 찾음. `_IRP`, `PIRP`, `nt!_IRP` 모두 `IRP`로 연결 |
| 인스펙터 `▶ 재생` | 선택 노드의 처리 경로 애니메이션(3장 참고). 조작은 그래프 아래 재생 막대에서 |
| 메모리 맵 영역·슬롯 클릭 | 저장·참조·매핑 등으로 연결된 항목에 초점 맞추기. 단일 노드 슬롯은 상세 열기 |
| 시나리오 선택 | 문서화된 파이프라인을 단계별로 재생 (`←` `→`) |
| `핵심` / `전체` | 영역별 핵심 노드만 보기 / 전체 노드 보기 |
| 휠·드래그, `+` `-` `0` | 확대·축소, 이동, 전체 맞춤 |
| 오른쪽 아래 `전체 지도` | 미니맵. 현재 보이는 범위를 표시하고 클릭·드래그로 이동. 포커스 중에는 숨김 |

### 축소 시 개요

전체 보기는 노드가 많아서 멀리서 보면 점이 됩니다. 그래서 확대 비율에 따라 표시를 바꿉니다.

- 큰 칸(멤버 40개 이상)은 **주제 블록**으로 나뉘어 선반식으로 쌓입니다. 예: `IRP · 스택 위치 · 완료 · 241`, `장치 · 드라이버 객체 · 295`.
- 멀리서 보면 노드 글씨 대신 블록 이름과 개수가 칸 너비에 맞춘 크기로 보입니다.
- 링 띠 이름은 칸이 좁으면 `RING 3`, `SYSCALL` 같은 짧은 이름으로 바뀝니다.

### 포커스 배치

재생, 메모리 맵 클릭, 시나리오를 시작하면 관련된 노드만 남깁니다.

- 층·열 구조는 그대로 두고, 빈 층과 빈 열은 없앤 뒤 다시 배치합니다. 노드는 원래 자리에서 새 자리로 이동하는 애니메이션(FLIP)을 거칩니다.
- 화면 위 `포커스` 막대의 `✕ 전체로`를 누르면 원래 배치와 카메라 위치로 돌아갑니다.

## 3. 처리 경로 재생의 의미

재생은 등록된 그래프 관계에서 추정한 예시입니다. 실제 실행 추적이나 특정 Windows 빌드의 호출 순서를 보장하지 않습니다. 시나리오는 작성자가 지정한 단계를 따로 재생합니다.

- **서로 다른 호출자는 별개의 진입 경로입니다.** 같은 함수에 여러 곳에서 들어온다고 해서 동시에 실행되는 게 아닙니다. 예를 들어 `IoCallDriver`는 `DeviceIoControl`, `DriverEntry`, `DRIVER_DISPATCH` 세 경로로 들어오며, 경로마다 따로 재생합니다.
- **동기 호출은 한 스레드에서 차례대로 실행됩니다.** 호출 간선은 한 단계에 하나씩 진행합니다. 한 노드가 넘기는 데이터(값·포인터)만 같은 단계에 함께 표시합니다.
- 경로가 앞 경로와 합류하면 `이후는 X에서 앞 경로와 같음`으로 표시합니다. 선택 노드 이후의 처리는 `어느 경로로 들어와도 같음`으로 한 번만 보여 줍니다.
- 모듈 단위 연결(예: `advapi32.dll → kernelbase.dll`)은 선택 노드 바로 옆에서만 씁니다. 모듈끼리 이어서 실제로 없는 호출 사슬을 만들지 않기 위해서입니다.
- 재생 막대는 그래프 아래에 따로 뜹니다. 일시정지(`Space`), 한 단계 이동(`←` `→` 또는 ◀ ▶), 슬라이더로 원하는 단계에 바로 가고, ⏹로 멈춥니다. 막대에는 지금 단계의 호출(`A → B`)이 함께 표시됩니다.
- 그 단계에서 오가는 구조체는 그래프 위가 아니라 **인스펙터 맨 위 고정 패널**(`이 단계에서 오가는 데이터`)에 카드로 나옵니다. 필드 형식은 헤더 선언, 없으면 PDB 레이아웃을 씁니다. 카드를 누르면 그 구조체로 이동합니다(재생 정지).

간선 역할별 표시:

| 역할 | 범례 | 의미 |
|---|---|---|
| call | 함수 호출 | 제어가 넘어감 |
| value | 값·구조체 전달 | 구조체·값이 인자나 필드로 전달됨. 인스펙터의 데이터 패널에 필드가 나열됨 |
| create | 생성 | 객체·메모리 할당 |
| release | 해제 | 참조 해제·메모리 반환 |
| pointer | 포인터 | 다른 객체를 가리킴 |
| dispatch | 핸들러 | 함수 포인터 테이블을 거친 간접 호출 |

## 4. 데이터 원칙

이 맵은 보안 공부 자료이므로 **지어낸 데이터를 넣지 않습니다.**

- 흐름·시나리오는 공개 문서(주로 Microsoft Learn의 WDK 문서)에 근거하며, 노트에 원문을 인용합니다.
- 구조체의 C 선언은 **공식 헤더에서 그대로 추출**합니다(5장). 손으로 쓴 레이아웃은 없습니다.
- 헤더에 포인터로만 선언된 불투명 구조체(`_EPROCESS`, `_ETHREAD` …)와 비공개 구조체(`_TOKEN`, `_OBJECT_HEADER`, `_MMVAD` …)는 헤더 선언이 없습니다. 레이아웃은 **Microsoft 공개 심볼(PDB)에서 읽은 것만** 보여 주고, 빌드·PDB GUID·출처를 함께 표시합니다(5장 「비공개 구조체: PDB 심볼 프로필」). 프로필이 없는 구조체는 심볼 이름과 `dt nt!_X` 명령만 표시합니다.
- CVE 번호, 구조체 오프셋·크기, IOCTL 값, 풀 태그 같은 값은 출처 없이 적지 않습니다.

## 5. 데이터 파이프라인

```
_glossary/**/*.md  ─┐
(노트 frontmatter) │
                   ├─▶ _plugins/glossary.rb ──┬─▶ site.data.glossary       (용어집 탭)
_data/kernel_map.yml ┤   (Jekyll 빌드 시)      ├─▶ /assets/glossary.json      (글 안의 호버 카드)
(배치·영역·흐름·시나리오) │                       ├─▶ /assets/glossary-html.json (WDK 레퍼런스 본문, 지연 로드)
                   │                         └─▶ /assets/kernel-map/data.json (뷰어)
_data/wdk_structs.json ┘
(헤더에서 추출한 C 선언)

kernel-map.html  ── fetch data.json ──▶ assets/kernel-map/model.js (buildModel)
                                    ──▶ D3 v7 SVG 렌더링 · 재생 · 메모리 맵 · 인스펙터
```

### 파일

| 경로 | 역할 |
|---|---|
| `kernel-map.html` | 뷰어 본체(`/kernel-map/view/`). CSS, 레이아웃, 렌더링, 재생, 포커스, 인스펙터 |
| `assets/kernel-map/model.js` | 데이터 → 그래프 모델. 층·클러스터 배정, 참조 해석(`lookup.resolve`), 핵심 뷰, 경고 |
| `assets/kernel-map/d3.v7.min.js` | D3 (라이선스: `LICENSE-d3.txt`) |
| `_plugins/glossary.rb` | 노트와 오버레이를 합쳐 JSON 생성, 구조체 노트에 C 선언 HTML 붙이기 |
| `_data/kernel_map.yml` | 맵 오버레이(6장) |
| `_data/wdk_structs.json` | 헤더에서 추출한 구조체 선언(생성물) |
| `_glossary/` | 노트 원본. 작성 규칙은 `_glossary/_가이드.md`, 템플릿은 `_glossary/_templates/` |
| `_tabs/kernel-map.md` | 사이트 탭 페이지 |
| `tools/kernel-map-standalone.cjs` | 서버 없이 열리는 단일 HTML 생성 |
| `tools/wdk/extract_structs.py` | WDK/SDK 헤더 → `_data/wdk_structs.json` |
| `tools/test/` | Ruby·Node 테스트 |

추적 모델과 뷰어(흐름 분석·관찰·추적 기능, 맵과 별도. [RESEARCH.md](RESEARCH.md), [TRACE-SCHEMA.md](TRACE-SCHEMA.md), 화면 디자인 [TRACE-UI.md](TRACE-UI.md)):

| 경로 | 역할 |
|---|---|
| `_data/kernel_trace.yml` | 추적 데이터: 주체, 인스턴스, 단계별 문맥과 동작, 갈래. 2026-12-17 기준 추적 11개, 갈래 30개 |
| `assets/kernel-map/trace.js` | 검증·계산·투영. 경계, 수명, 입력 전파, 학습용 표지(W1~W11) |
| `/assets/kernel-map/trace.json` | `_plugins/glossary.rb`가 내보내는 데이터 |
| `kernel-map-trace.html` | 추적 뷰어(`/kernel-map/trace/`). 단계 × 인스턴스 격자, 선택 상세, 경계 장부·입력 추적·학습 표지 탭, 갈래 비교. 선택은 `#t=…&v=…&s=…&i=…&c=…` 해시에 남는다 |
| `assets/kernel-map/trace-view.js` | 뷰어의 순수 도우미: 격자 행·열, 해시, 링크. `tools/test/kernel-trace-view.test.cjs` |
| `tools/check-kernel-trace.cjs` | 빌드 산출물 검사(노드 이름, 갈래별 기대 표지) |
| `tools/wdk/extract_funcs.py` | WDK 헤더 → 함수 선언(형식, SAL, IRQL). 연구용, 빌드 미연결 |

## 6. 데이터 추가·수정

### 노트(frontmatter)

노트에 아래 키를 적으면 `kernel_map.yml`보다 우선합니다. 자세한 내용은 `_glossary/_가이드.md`에 있습니다.

| 키 | 값 | 예 |
|---|---|---|
| `kind` | `function` `struct` `field` `component` `concept` … | `kind: struct` |
| `ring` | `user` / `kernel` | `ring: user` |
| `module` | 모일 모듈·구성요소 하나 | `module: "[[afd.sys]]"` |
| `memory` | `user` `nonpaged` `paged` `registry` `ptes` `session` `images` | `memory: [nonpaged]` |
| `edges` | `"라벨 [[대상]]"` 목록. 방향은 이 노트 → 대상 | `edges: ["할당 [[IRP]]"]` |
| `decl` | 선언 위치(열·상자). 출처 id나 헤더 이름 | `decl: wdm` |
| `defined_in` | 헤더·바이너리. `decl`이 없으면 여기 있는 `xxx.h`로 열을 정함 | `defined_in: "wdm.h · NtosKrnl.exe"` |

### `_data/kernel_map.yml`

노트만으로는 알 수 없는 정보를 담습니다. 노드는 파일 이름·title·별칭·`nodes[].name` 중 무엇으로든 참조할 수 있고, 대소문자는 무시합니다.

| 섹션 | 내용 |
|---|---|
| `anchors` | 클러스터 중심 노드·그룹 |
| `rules` | 유저 모드 판정, 이름 접두사 → 클러스터(`^Afd` → `afd.sys`, `^Ex` → Executive Support …) |
| `layers` | 행(층): `id`, `label`, `sub`, `ring`, `clusters`, `desc` |
| `columns`, `declarations` | 열과 선언 출처(헤더 → 공개 수준) |
| `nodes` | 아직 노트가 없는 맵 전용 노드 |
| `edges` | `[출발, 도착, "라벨", "출처 경로"]` 흐름 화살표. 출처는 선택 사항이며 같은 방향의 같은 두 노드는 하나의 선에 원래 설명과 출처를 각각 보존 |
| `regions` | 메모리 맵 영역(주소 범위, 슬롯 → 노드) |
| `memory_relations` | 출처와 조건을 명시한 메모리 관계 |
| `scenarios` | 단계별 `nodes`, `regions`, `state`, `text`, `source`, `quote` |
| `core` | 핵심 뷰 노드. `core_flows: false`이면 오버레이 간선의 출처 유무와 무관하게 핵심 항목을 지정 |

### 메모리 관계와 수명

`memory`와 슬롯은 탐색용 연결입니다. `memory_relations`에는 주체 `node`, 역할 `role`, 대상 노드 `to` 또는 설명 `target`, 조건 `when`, 근거 `source`를 씁니다. `region`은 해당 조건에서 특정할 수 있을 때 적습니다. 저장 관계에는 반드시 필요합니다.

```yaml
memory_relations:
  - { node: IRP, role: storage, region: nonpaged, target: "IRP 본체", when: "IoAllocateIrp로 할당한 경우", source: wdm/nf-wdm-ioallocateirp.md }
  - { node: IRP.UserBuffer, role: points, region: user, target: "사용자 출력 버퍼", when: "사용자 앱의 METHOD_NEITHER 요청", source: kernel/buffer-descriptions-for-i-o-control-codes.md }
```

- 필드는 가장 가까운 부모의 명시적 `storage`만 물려받습니다. 포인터 대상, 함수의 매핑 결과, 일반 태그는 상속하지 않습니다. `memoryFacts`에 근거와 상속 경로가 남습니다. `directRegions`는 직접 연결만, `regions`는 상속을 포함한 고유 영역을 담습니다.
- `nonpaged`는 비페이지 풀을 포함한 상주 메모리 관련 분류입니다. `ptes`는 시스템 매핑과 스택의 관련 항목입니다. 두 항목은 동시에 적용될 수 있습니다. 개수는 연결된 노드 수입니다.
- `steps[].state`는 해당 단계 직후의 상태를 전부 적는 표입니다. 예를 들어 `state: { 섹션핸들: "닫힘", 뷰: "매핑 유지" }`는 `regions: [user]`와 함께 씁니다. 뷰까지 해제되면 `regions: []`로 강조를 끕니다. `regions`를 생략한 단계만 노드의 관련 영역을 자동 표시합니다. 상태를 기록할 때는 영역과 출처를 명시합니다.
- DDI 문서 경로는 `wdm/…md`, 개념 문서는 `kernel/…md`, Win32 API는 `win32/ntdef/…md` 형식입니다. 출처 링크는 각 설명에 대한 근거이며 노트 전체의 검토 상태와 별개입니다.

참조가 어떤 노드로도 풀리지 않으면 모델이 경고를 냅니다(예: `core: 노드 없음 X`). 수정한 뒤에는 경고가 0개인지 확인하세요.

### 구조체 C 선언 다시 만들기

1. NuGet 패키지 `Microsoft.Windows.WDK.x64`와 `Microsoft.Windows.SDK.CPP`를 같은 빌드로 받습니다(현재 `10.0.26100.6584`).
2. `wdm.h`, `ntddk.h`, `ntifs.h`, `ntdef.h`, `guiddef.h`, `fltKernel.h`, `ndis.h`, `nbl.h`, `wdfdriver.h`, `wdfio.h`, `wdfobject.h`를 한 폴더에 풉니다.
3. 구조체 노트의 이름 목록(`names.txt`, 한 줄에 하나)을 만들고 실행합니다.

```bash
python3 -I tools/wdk/extract_structs.py hdr names.txt _data/wdk_structs.json "WDK·SDK 10.0.26100.6584"
```

결과는 `structs`(선언 전체), `opaque`(포인터만 공개), `private`(PDB 타입 이름만), `aliases`(`#define`/`typedef` 별칭)로 나뉩니다. 공식 헤더에 없는 이름은 선언 없이 남습니다. 현재 그런 이름은 IDT, SSDT, Echo 샘플의 QUEUE_CONTEXT입니다(ACE는 `ACE_HEADER` + 형식별 구조체를 묶는 개념 노드, `NDIS_OBJECT_HEADER`는 `objectheader.h`).

### 비공개 구조체: PDB 심볼 프로필

헤더에 레이아웃이 없는 구조체는 Microsoft 공개 심볼 서버의 PDB에서 읽습니다. 한 빌드의 PDB가 `_data/symbols/` 아래 JSON 하나(=프로필)이며, 여러 개를 두면 인스펙터에서 빌드를 고를 수 있습니다(선택은 브라우저에 저장). 기본값은 가장 최신 빌드이고, `_data/kernel_map.yml`의 `symbols.default`로 바꿀 수 있습니다.

현재 프로필: `ntkrnlmp-26100.10248` — `ntoskrnl.exe` 10.0.26100.10248(Windows 11 24H2), `ntkrnlmp.pdb` GUID `21A72870B43DE2BD731DCBDAA3A5643F` age 1, 구조체 32개(`tools/pdb/names.txt`).

1. 대상 `ntoskrnl.exe`의 PE 타임스탬프·이미지 크기로 심볼 서버에서 바이너리를, 바이너리의 CodeView 레코드(GUID·age)로 PDB를 받습니다(`msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/<GUID><age>/ntkrnlmp.pdb`).
2. `llvm-pdbutil dump -types ntkrnlmp.pdb > types.txt`
3. 실행합니다.

```bash
python3 -I tools/pdb/extract_pdb_types.py types.txt tools/pdb/names.txt _data/symbols/ntkrnlmp-26100_10248.json --id ntkrnlmp-26100.10248 --module ntoskrnl.exe --build 10.0.26100.10248 --pdb ntkrnlmp.pdb --guid 21A72870B43DE2BD731DCBDAA3A5643F --age 1 --label "Windows 11 24H2 · KB5135566 (2026-12)"
```

익명 공용체·구조체는 그 자리에 펼치고, 비트필드는 `Pos n, m Bits`로 적습니다(WinDbg `dt`와 같은 표기). 같은 이름의 정의가 둘 이상이면(`_KPCR`, `_KPRCB`) 가장 큰 것을 씁니다. 오프셋은 그 빌드에서만 유효합니다.

## 7. 빌드·테스트

```bash
bundle exec jekyll build
```

```bash
ruby tools/test/glossary_test.rb
```

```bash
node --test tools/test/*.cjs
node tools/check-kernel-map.cjs _site
```

```bash
node tools/kernel-map-standalone.cjs _site _site/kernel-map/standalone.html
```

```bash
LANG=C.UTF-8 LC_ALL=C.UTF-8 bundle exec htmlproofer _site --disable-external --ignore-urls "/^http:\/\/127.0.0.1/,/^http:\/\/0.0.0.0/,/^http:\/\/localhost/" --ignore-files "/kernel-map\/standalone\.html/,/glossary\/index\.html/"
```

로컬에서 볼 때는 `_site`에서 정적 서버를 띄우고 `/kernel-map/view/`를 엽니다. `data.json`을 fetch하므로 `file://`로는 열리지 않습니다. 파일로 열려면 단일 파일 버전을 쓰세요.

```bash
cd _site && python3 -m http.server 4000
```

배포는 `main` 브랜치에 push하면 GitHub Actions의 **Build and Deploy** 워크플로가 담당합니다.

## 8. 알려진 한계

- 재생 경로는 맵에 기록된 간선만 따라갑니다. 문서에 없는 실제 내부 호출은 나오지 않습니다.
- 메모리 맵의 영역 크기·순서는 개념도입니다(실제 비율 아님, KASLR로 배치가 바뀜).
- 재생 중 일부 간선 라벨(예: `syscall (SSN in eax)`)이 화면 밖으로 잘릴 수 있습니다.
- 전체 보기는 SVG 요소가 약 2만 개라 저사양 기기에서는 확대·축소가 느릴 수 있습니다.
- 실행 흐름(flow) 간선이 있는 노드는 전체 3,491개 중 318개입니다. 관계가 없는 노드도 있습니다. 소속과 문서 링크는 호출 순서를 의미하지 않습니다.
- PDB 레이아웃은 프로필의 빌드 하나 기준입니다. 다른 빌드를 디버깅할 때는 그 빌드의 심볼로 `dt nt!_X`를 직접 확인하세요.
