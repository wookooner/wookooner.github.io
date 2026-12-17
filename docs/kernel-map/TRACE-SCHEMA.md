# 추적 모델 스키마 (`_data/kernel_trace.yml`)

2026-12-16 · 확정본(G7-a) · 연구 배경: [RESEARCH.md](RESEARCH.md) · 모델: `assets/kernel-map/trace.js` · 검사: `tools/check-kernel-trace.cjs` · 테스트: `tools/test/kernel-trace.test.cjs`

흐름 분석·관찰·추적 기능을 위한 데이터 형식이다. 기존 커널 맵(`_data/kernel_map.yml`, `model.js`, `/kernel-map/view/`)과는 별도로 동작한다. 맵과 연결되는 지점은 노드 이름뿐이다. 노드 이름은 맵의 `lookup.resolve`로 해석되며, 해석되지 않는 이름은 검사에서 실패한다.

빌드하면 `_plugins/glossary.rb`가 이 파일을 그대로 `/assets/kernel-map/trace.json`으로 내보낸다.

---

## 1. 전체 구조

```yaml
traces:
  - id: ioctl                       # 고유 id
    title: "…"
    scenario: ioctl                 # (선택) 맵 시나리오 id. 있으면 맵에 존재해야 한다
    variants:                       # (선택) 갈래. 없으면 default 하나
      - { id: buffered, label: "METHOD_BUFFERED" }
      - { id: neither-twice, label: "…", mistake: true }   # 학습용 오류 갈래
    agents: { <id>: Agent, … }      # 책임 주체 (PROV Agent)
    instances: { <id>: Instance, … }# 이 추적의 값과 객체 (PROV Entity)
    steps: [Step, …]                # 순서 있는 단계 (PROV Activity)
    expect: { <variant>: [W…] }     # 갈래별로 계산돼야 하는 표지. 생략하면 없음
```

`only: [갈래…]`는 agent, instance, step, op 어디에나 붙일 수 있다. 그 갈래에서만 존재한다는 뜻이다.

## 2. Agent

| 키 | 값 |
|---|---|
| `kind` | `process` · `component` · `driver` · `device` · `system` |
| `zone` | `user` · `kernel` · `device` · `config` |
| `node` | (선택) 맵 노드 이름 |
| `label` | 화면에 보일 이름 |

`zone`이 `kernel`인 주체의 동작만 W 규칙의 판정 대상이다. `kind: driver`인 주체만 W6(길이 검사)과 W8(출력 채움)의 책임을 진다. 이 규칙은 I/O 관리자가 하는 복사와 드라이버 몫을 구분하기 위한 것이다.

## 3. Instance

| 키 | 값 |
|---|---|
| `origin` | 누가 통제하는가. 아래 표 |
| `node` 또는 `label` | 둘 중 하나는 있어야 한다. `node`는 타입 노드(예: `MDL`) |
| `owner` | (선택) 소유 agent. 사용자 메모리라면 그 주소가 유효한 프로세스 |
| `zone` | (선택) 사는 곳 |
| `describes` | (선택) 다른 인스턴스를 기술한다(MDL → 사용자 버퍼). `map`할 때 출처가 이 인스턴스로 이어진다 |
| `live: inferred` + `because` | 다른 주체가 내용을 바꿀 수 있다는 판단이 추론일 때. 근거 문서를 단다 |
| `escapes: true` + `note` | 수명이 이 추적 밖으로 이어진다. W5 판정에서 뺀다 |
| `scope: local` | 단계 안에서만 쓰는 값(지역 사본 등). W5 판정에서 뺀다 |

| origin | 의미 | 분석상 성질 |
|---|---|---|
| `U.val` `U.len` `U.code` `U.name` | 사용자가 고른 값 | 통제 가능 |
| `U.handle` | 사용자 핸들 | 통제 가능, `resolve`의 W4 판정 대상 |
| `U.ptr` | 사용자 VA 포인터 | 통제 가능 |
| `U.mem` | 사용자 VA의 내용 | 통제 가능 + **변할 수 있음** + 사용자 주소 → W1, W2, W3 대상 |
| `U.via` | 사용자가 간접적으로 고른 값(예: 생성 프로세스가 고른 실행 파일 이름). `because` 필수 | 통제 가능 |
| `K.copy` | 커널 사본 | 통제 여부는 `capture` 원본에서 물려받고, 변하지 않음 |
| `K.alias` | 사용자 페이지의 커널 매핑 | 통제 여부와 변함 여부를 `map` 원본에서 물려받음 |
| `K.obj` | 객체 포인터 | `resolve` 결과면 "사용자가 고른 객체" |
| `K.own` | 커널이 만든 값 | – |
| `CFG` | 구성 저장소에서 온 값 | B8 경계 |
| `HW` | 장치에서 온 값 | B7 경계 |

## 4. Step

| 키 | 값 |
|---|---|
| `id` | 추적 안에서 고유 |
| `do` | 이 단계의 함수나 개념 노드 이름 |
| `by` | 주체 agent id |
| `ctx` | 바뀌는 문맥만 적는다. 나머지는 앞 단계에서 물려받는다 |
| `ctl` | 이 단계로 제어가 들어온 방식 `{ kind, via, from }` |
| `text` | 설명 |
| `src` / `quote` | 출처 문서와 원문 인용 |
| `basis` | 출처 등급. 아래 7장 |
| `ops` | 이 단계가 데이터에 하는 일 |

`ctx` 키: `mode`(user·kernel), `prev`(PreviousMode: user·kernel), `thread`(requester·creator·arbitrary·system·worker), `process`(agent id 또는 arbitrary·system·registry), `irql`(PASSIVE·APC·DISPATCH·DIRQL).

**문맥 상속은 단계 순서로만 일어난다.** 콜백·DPC·ISR은 호출하는 쪽이 문맥을 정하므로 작성자가 `ctx`를 명시해야 한다(G6-b, G6-c에서 확인한 결과다. 상속 규칙으로는 자동으로 정할 수 없다).

`ctl.kind`: `call` · `syscall` · `dispatch`(함수 포인터) · `callback` · `interrupt` · `queue`(DPC·작업 항목) · `return`. `ctl.from`이 다른 드라이버면 디스패치는 B4, 아니면 B3이다.

## 5. Op

| op | 인자 | 수명 카운터 | 분석에서의 의미 |
|---|---|---|---|
| `create` / `free` | what | life ±1 | free 뒤 사용 W9, 잠금·매핑이 남은 채 free하면 W11 |
| `ref` / `deref` | what | ref ±1 | |
| `open` / `close` | what | handle ±1 | |
| `acquire` / `release` | what | lock ±1 | |
| `lock` / `unlock` | what | pin ±1 | 페이지 잠금 |
| `map` / `unmap` | from, to / what | map ±1 (to) | `to`가 `from`(과 `describes`)에서 파생된다 |
| `register` / `unregister` | what | reg ±1 | |
| `queue` / `dequeue` / `run` | what | queue ±1 / −1 / −1 | |
| `read` / `write` / `zero` | what, (len) | – | 접근. W1·W2·W3·W6 판정 |
| `restrict` | what | – | 값을 줄이기만 하는 쓰기(예: DesiredAccess) |
| `probe` | what, (len) | – | 검증 사실 추가. 내용은 그대로 |
| `check` | what, kind | – | kind: len · access · type · owner · value · null · mode |
| `capture` | from, to, (len) | – | 새 사본. 이후 변하지 않음 |
| `copyout` | from, to, (len) | – | 커널 → 사용자 복사. B5, W8 |
| `resolve` | from, to, mode, (type), (ref) | ref +1 (ref: true) | 핸들 → 객체. W4, W10 |
| `put` | what, into, (field) | – | 값을 구조체 필드에 넣음 |
| `pass` | what, to(함수 노드, `.매개변수` 허용) | – | 함수 인자로 전달. W7 싱크, Zw면 W4 |
| `return` | what, to(agent) | – | 값을 주체에게 돌려줌. 사용자면 B5 |
| `signal` / `wait` | what | – | |

op에는 `by`(단계 주체와 다를 때), `src`, `basis`/`because`/`cite`, `field`, `only`를 붙일 수 있다.

## 6. 계산 결과 (`trace.js`)

| 함수 | 결과 | 쓰는 질문 |
|---|---|---|
| `analyze(def, variant)` | 단계, 인스턴스(오염·카운터·타임라인·파생), 경계, 표지 | 전체 |
| `spine(A)` | 단계 + 문맥 + 제어 + ops + 경계 + 표지 | Q1 Q2 Q7 |
| `lens(A, id)` | 인스턴스 타임라인, 조상·자손, 표지 | Q3 Q5 |
| `ledger(A)` | 경계 통과 목록. 데이터 경계마다 그 값(과 조상)에 대한 검사와 사용 전후 여부 | Q4 |
| `inputs(A)` | 통제 가능한 값마다 도달 범위, 쓰는 단계, 싱크 | Q3 Q6 Q8 |
| `flags(A)` | W 표지와 근거 문서 | Q4 Q6 Q8 |
| `compare(def, a, b)` | 두 갈래의 단계별 ops 차이 | 갈래 비교 |
| `typeIndex(defs, resolve)` | 노드 → 그 노드를 인스턴스·단계로 쓰는 추적 | 맵에서 진입 |

경계 코드: B1 syscall 진입 · B3 I/O 관리자 → 드라이버 · B4 드라이버 → 하위 드라이버 · B5 커널 → 사용자 · B6 임의 스레드 문맥 · B7 장치 · B8 구성 저장소 · B10 콜백 · DATA 커널 주체가 통제 가능한 값을 처음 사용.

표지: W1 검증 없는 사용자 메모리 접근 · W2 double fetch · W3 문맥 밖·높은 IRQL 사용자 메모리 · W4 접근 모드 불일치 · W5 수명 불균형 · W6 길이 미검사 · W7 싱크 도달 · W8 출력 미초기화 · W9 해제 후 사용 · W10 타입 검사 없는 핸들 해석 · W11 잠금·매핑이 남은 채 해제. 표지는 "문서가 하지 말라는 것"을 가리키는 학습용 표시다. 실제 드라이버의 버그를 판정하지 않는다.

## 7. 출처 규칙

모든 단계는 `src`나 `basis` 중 하나를 가진다. op에 따로 달 수도 있다.

| basis | 필수 | 뜻 |
|---|---|---|
| `doc` (기본, `src`가 있으면) | `src` | 공식 문서 |
| `inferred` | `because` (문서 목록) | 문서들에서 추론. 화면에 추론으로 표시해야 한다 |
| `symbol` | `cite` | 공개 심볼에서 확인한 내부 이름(예: IopXxxControlFile) |
| `book` | `cite` | 책(예: Windows Internals) |

`src` 형식: `kernel/…md`, `wdm/…md` 같은 Learn 문서 경로 또는 `https://` URL.

## 8. 검사 (`tools/check-kernel-trace.cjs`, CI에서 실행)

1. `validate`: 어휘(origin, op, ctx, ctl, check.kind, basis), 참조(agent, instance, 갈래), 갈래 일관성(op이 그 갈래에 없는 인스턴스를 건드리면 실패), 노드 이름 해석, 출처 규칙.
2. 맵 시나리오 id 존재.
3. 갈래마다 계산한 표지가 `expect`와 정확히 같아야 한다. 정상 갈래에서는 표지가 0개여야 하고, `mistake` 갈래에는 `expect`가 있어야 한다.
