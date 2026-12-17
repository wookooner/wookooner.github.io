# Kernel Map 아키텍처 연구: 흐름 · 수명 · 입력 · 경계 · 동작

2026-12-16 · 연구 단계 완료(디자인 전) · 기준 커밋 `801247c` · 관련 문서: [추적 스키마](TRACE-SCHEMA.md) · [UI 구조](UI-ARCHITECTURE.md) · [데이터 검토](REVIEW.md)

이 문서는 화면을 그리기 전에 "무엇을 보여 줘야 하는가"를 정하기 위한 연구 기록이다. 화면 배치, 색, 위젯 같은 디자인은 다루지 않는다. 디자인은 7장의 완료 조건을 모두 채운 뒤 시작한다.

---

## 0. 목표 (Goal)

> 사용자가 시나리오의 한 단계나 노드 하나를 골랐을 때 다음 다섯 가지를 **출처와 함께** 한 번에 파악하게 하는 **정보 모델**을 정의한다.
>
> 1. **흐름**: 제어가 어떤 순서로, 어느 계층을 지나 이동하는가
> 2. **수명**: 객체 *인스턴스*가 언제 생기고, 참조되고, 사라지는가. 해제 책임은 누구에게 있는가
> 3. **입력**: 사용자가 통제하는 값이 무엇이고, 어디서 들어와 어디까지 전파되는가
> 4. **경계**: 그 값이 어떤 경계를 넘을 때 누가 무엇을 검증하고, 무엇을 검증하지 않는가
> 5. **동작**: 각 단계가 데이터에 실제로 하는 일. 할당, 복사, 검증, 매핑, 핸들 해석, 디스패치, 완료 등

### 완료 조건

| # | 조건 | 상태 |
|---|---|---|
| G1 | 공식 문서 근거로 아키텍처 사실(구역, 경계, 모드, 주소 공간, IRQL, IRP·객체 수명)을 수집한다 | ✅ 2장 |
| G2 | 기존 모델링 방법(위협 모델 DFD, W3C PROV, syzlang, CPG, SAL, SDV 규칙)을 비교하고 가져올 것을 정한다 | ✅ 3장 |
| G3 | 정보 모델 초안(스키마와 파생 규칙)을 만든다 | ✅ 4장 |
| G4 | 실제 시나리오 3개를 모델로 직접 옮겨, 1장의 질문 Q1~Q8에 답할 수 있는지 확인한다 | ✅ 5장 |
| G5 | 데이터 출처별로 자동화할 수 있는 양을 저장소 데이터로 측정한다 | ✅ 6장 |
| G6 | 남은 시나리오 유형(레지스트리, 콜백, DPC·ISR)으로 스키마를 검증하고 확정한다 | ✅ 5.5~5.8장 |
| G7 | 스키마 검사 규칙을 정의하고, 파일럿 시나리오를 YAML로 옮기고, 계산과 테스트를 만든다 | ✅ 5.9~5.10장, 6.1장, [TRACE-SCHEMA](TRACE-SCHEMA.md) |
| G8 | 모델 위에서 필요한 **질의(투영)** 목록을 확정한다. 이것이 UI 아키텍처의 입력이다 | ✅ 8장 |

G1~G8을 모두 마쳤다. 다음 단계는 디자인이다(9장).

---

## 1. 독자가 답할 수 있어야 하는 질문 (수용 기준)

모델이 좋은지는 아래 질문에 답할 수 있는지로 판단한다. 각 질문은 단계 하나를 고른 상태에서 **두 번 이내의 조작**으로 답할 수 있어야 한다.

| # | 질문 | 다섯 축 |
|---|---|---|
| Q1 | 이 요청에서 제어는 어떤 순서로 어느 계층을 지나는가? 동기 호출, 함수 포인터 디스패치, 콜백, 비동기(DPC, 완료 루틴)가 구분되는가? | 흐름 |
| Q2 | 이 단계는 어떤 문맥에서 실행되는가? 모드, PreviousMode, 요청 스레드인지 임의 스레드인지, IRQL. 그래서 사용자 포인터가 유효한가? | 흐름·경계 |
| Q3 | 사용자가 통제하는 값(값, 길이, 포인터, 핸들, 제어 코드, 이름)은 무엇이고 어디까지 전파되는가? | 입력 |
| Q4 | 경계를 넘을 때 I/O 관리자와 드라이버가 각각 무엇을 검증하는가? 빠진 검증은 무엇인가? | 경계 |
| Q5 | 이 객체 인스턴스는 지금 어떤 상태이고, 누가 만들었고, 누가 해제해야 하는가? | 수명 |
| Q6 | 같은 사용자 메모리를 캡처 없이 두 번 읽는가? | 입력·동작 |
| Q7 | 이 단계는 데이터에 무엇을 하는가? | 동작 |
| Q8 | 사용자 입력이 위험한 API(물리 메모리 매핑, 프로세스 핸들 열기 등)의 인자에 닿는가? | 입력·경계 |

현재 맵은 Q1만 부분적으로 답한다. Q2·Q5는 노드 수준 메모리 표시와 시나리오의 `state`로 일부만 답하고, Q3·Q4·Q6·Q8은 답하지 못한다.

---

## 2. 아키텍처 조사 결과

### 2.1 구역(zone): 데이터와 코드가 "사는 곳"

| 구역 | 내용 | 근거 |
|---|---|---|
| **Z-U** 사용자 프로세스 | 프로세스마다 사설 VA와 사설 핸들 테이블을 가진다. 64비트 사용자 VA는 0x000'00000000~0x7FFF'FFFFFFFF(128 TB) | "Each user-mode process has its own private virtual address space." [VAS] · "Each application runs in isolation." [UMKM] |
| **Z-K** 시스템 공간 | 커널 모드 코드 전체가 VA 하나를 공유한다. 드라이버끼리, 드라이버와 OS 사이도 격리되지 않는다 | "All code that runs in kernel mode shares a single virtual address space." [UMKM] |
| **Z-D** 장치 | MMIO, DMA, 인터럽트. 위협 모델에서 외부 개체로 다룬다 | DFD의 외부 개체는 "typically the operating system, a user process, and the device." [TM] |
| **Z-C** 구성 저장소 | 레지스트리, 설치 파일, 디렉터리. 위협 모델에 포함해야 하는 입력이다 | 레지스트리 키, 파일, 설치 항목을 모델에 포함하라고 한다 [TM] |
| **Z-O** 다른 드라이버 | 같은 커널 공간이지만, 권한이 다른 경로에서 오면 신뢰 경계가 된다 | 드라이버↔드라이버 경로도 권한 수준이 다르면 "crossing a trust boundary." [SEC] |
| **Z-N** 네트워크·서버 서비스 | IRP의 RequestorMode가 출처와 무관하게 KernelMode일 수 있다 | "In IRPs that arrive from the network or the Server service (SRVSVC), the value of RequestorMode is KernelMode" [TM] |

Z-K 안의 페이지드 풀, 비페이지드 풀, 시스템 매핑 같은 하위 영역은 기존 메모리 맵의 `regions`가 이미 다룬다. 이 연구가 추가로 필요하다고 보는 것은 **값이 어느 구역 출신인가**라는 축이다.

### 2.2 경계 통과 카탈로그

경계는 "선"이 아니라 **구역이나 실행 모드가 바뀌는 지점**으로 정의한다. Microsoft의 정의는 "A trust boundary is any code execution path that crosses from a lower privileged process into a higher privileged process."이고, "Any data that crosses a trust boundary is untrusted and must be validated."이다 [SEC].

| # | 경계 | 무엇이 넘어가나 | 시스템이 하는 일 | 드라이버 몫 | 근거 |
|---|---|---|---|---|---|
| B1 | syscall 진입(U→K) | 인자 값, 포인터, 핸들 | 트랩이 스레드의 PreviousMode를 UserMode로 설정한다. Nt 루틴은 이 값을 보고 프로브할지 정한다 | – | [PM] |
| B2 | 장치 열기(핸들 생성) | 접근 권한 | I/O 관리자가 장치 객체 보안 설명자를 호출자 토큰과 비교하고, 허용된 권한을 핸들에 저장한다 | 이름공간은 FILE_DEVICE_SECURE_OPEN이 없으면 검사되지 않는다(WDM) | [SEC] |
| B3 | I/O 관리자 → 드라이버 디스패치 | IRP, 버퍼, 길이, 코드 | RequiredAccess 검사, 버퍼 방식에 따른 시스템 버퍼·MDL 준비. RequestorMode에 PreviousMode를 복사한다 | 길이 검사, 32비트 코드 전체 비교, 내장 포인터 검증, METHOD_NEITHER 전부 | [IOSEC] [BUF] [ERR] [PM] |
| B4 | 드라이버 → 하위 드라이버 | IRP | 없음 | 통과 드라이버가 검증하지 않으면 위험이 전파된다 | [SEC] |
| B5 | 커널 → 사용자(완료) | 출력 데이터, 상태 | BUFFERED는 I/O 관리자가 원래 스레드에서 시스템 버퍼를 사용자 버퍼로 복사하고, Information 값을 신뢰한다 | 출력 버퍼 0 초기화, Information 정확성 | [BIO] [IOSEC] |
| B6 | 문맥 전환 | 사용자 주소의 유효성 | 디스패치 루틴은 요청자의 임의 스레드에서, DPC·ISR은 임의 프로세스의 임의 스레드에서 실행된다 | 요청 프로세스 문맥이 아니면 사용자 주소를 쓰지 않는다 | [VAS] [HP] |
| B7 | 장치 → 커널 | 인터럽트, DMA 데이터 | ISR(DIRQL) → DPC(DISPATCH_LEVEL) | 장치 입력 검증 | [HP] [TM] |
| B8 | 구성 → 커널 | 서비스 키, 값 | 드라이버 로드 경로가 서비스 키를 읽는다 | 레지스트리 값 검증 | [TM] |
| B9 | 커널 내부 재진입(Zw) | 커널이 만든 인자 | Zw 래퍼가 PreviousMode를 KernelMode로 바꿔 Nt를 호출하고 되돌린다. 검사가 생략된다 | 사용자 출처 값을 Zw나 KernelMode 인자로 넘기면 안 된다 | [PM] [OH] |

B9는 이 블로그의 [Access mode mismatch](../../_posts/2026-12-09-windows-kernel-access-mode-mismatch.md) 글이 다루는 버그 유형이 생기는 자리다. 경계가 "사용자→커널"만 있는 게 아니라 커널 안에서도 **검증 의무가 사라지는 지점**이 있다는 점이 중요하다.

### 2.3 입력의 출처 분류(origin)

데이터 값마다 출처 라벨을 하나 붙인다. 라벨은 그 값을 **누가 통제할 수 있는가**를 뜻한다.

| 라벨 | 의미 | 예 |
|---|---|---|
| `U.val` | 사용자가 고른 스칼라 값 | 플래그, 인덱스 |
| `U.len` | 사용자가 고른 길이 | InputBufferLength, OutputBufferLength |
| `U.ptr` | 사용자 VA를 가리키는 포인터. 내장 포인터 포함 | Type3InputBuffer, UserBuffer, 버퍼 안의 포인터 |
| `U.mem` | 사용자 VA에 있는 내용. 다른 스레드가 언제든 바꿀 수 있다 | 사용자 입력 버퍼 내용 |
| `U.handle` | 사용자 핸들 테이블의 핸들 값 | IOCTL로 넘긴 이벤트 핸들 |
| `U.code` | 제어 코드 | IoControlCode |
| `U.name` | 객체 이름, 경로 | OBJECT_ATTRIBUTES.ObjectName |
| `K.copy` | 커널이 캡처한 사본. 내용은 사용자 값이지만 더는 바뀌지 않는다 | SystemBuffer(BUFFERED) |
| `K.alias` | 사용자 물리 페이지를 커널 VA로 다시 매핑한 것 | MDL 시스템 매핑 |
| `K.obj` | 커널 객체 포인터(핸들을 해석한 결과 등) | FILE_OBJECT |
| `K.own` | 커널이 만든 값 | IoAllocateIrp가 돌려준 IRP |
| `CFG` | 구성 저장소에서 읽은 값 | 서비스 키의 ImagePath |
| `HW` | 장치에서 온 값 | 레지스터 값, DMA 버퍼 |

**IOCTL 버퍼 방식별 출처 표**는 공식 문서만으로 채울 수 있다. 이 표가 IRP 필드 노트에 붙어야 할 "타입 수준 사실"이다.

| 방식 | 입력 위치 | 출력 위치 | 출처 | 누가 준비 |
|---|---|---|---|---|
| BUFFERED | `Irp->AssociatedIrp.SystemBuffer` | 같은 버퍼(덮어씀) | `K.copy` ← `U.mem`. 크기는 두 길이 중 큰 값 | I/O 관리자가 비페이지 시스템 버퍼를 할당하고, 보내기 전에 복사하고, 완료 후 원래 스레드에서 되돌려 복사한다 [BUF] [BIO] |
| IN/OUT_DIRECT | `SystemBuffer` | `Irp->MdlAddress`(MDL) | 입력은 `K.copy`, 출력은 `K.alias` ← `U.mem` | 시스템이 MDL을 준비한다. 시스템 주소는 MmGetSystemAddressForMdlSafe로 얻고 NULL을 검사한다 [BUF] [IOSEC] |
| NEITHER | `Parameters.DeviceIoControl.Type3InputBuffer` | `Irp->UserBuffer` | `U.ptr` 둘 다 | 없음: "The I/O manager does no validation whatsoever" [ERR] |

길이는 모든 방식에서 `U.len`이다(`Parameters.DeviceIoControl.InputBufferLength`/`OutputBufferLength`) [BUF].

### 2.4 동작 어휘(operation)

단계가 데이터에 하는 일을 고정된 동사로 적는다. 동사는 공식 문서에 나오는 동작에서만 골랐다.

| 묶음 | 동사 | 의미 · 근거 |
|---|---|---|
| 제어 | `call`, `dispatch`(함수 포인터 경유), `callback`, `queue`(DPC·작업 항목), `complete`, `return` | IRP 경로 [EX] |
| 수명 | `create`, `free`, `ref`, `deref`, `open`(핸들), `close` | 참조 수와 핸들 수 [LC] |
| 검증 | `probe`, `check.len`, `check.access`, `check.type`, `check.owner` | ProbeForRead/Write [ERR], 길이 [SIZE], RequiredAccess·IoValidateDeviceIoControlAccess [IOSEC], ObjectType [ObRef], 파일 객체 소유 [FVOH] |
| 변환 | `capture`(사본 생성), `map`(별칭 생성), `resolve`(핸들→포인터), `copyout`, `zero` | 시스템 버퍼 복사 [BIO], MDL 매핑, 핸들 해석 [ObRef], 0 초기화 [IOSEC] |
| 접근 | `read`, `write` | 매개변수 방향 `[in]`/`[out]` |
| 문맥 | `raise`, `lower`(IRQL), `acquire`, `release`(락), `attach`, `detach`, `wait`, `signal` | IRQL 표 [HP] |

**검증과 변환을 구분하는 것**이 핵심이다.

- `probe`, `check.*`는 데이터를 바꾸지 않는다. 그 인스턴스에 **"검증됨" 사실**을 덧붙일 뿐이다. 그래서 `U.mem`을 프로브한 뒤에도 다른 스레드가 내용을 바꿀 수 있다. 문서도 "subsequent changes in the application address space could cause that state to change"라고 경고한다 [PFR].
- `capture`는 **새 인스턴스**(`K.copy`)를 만든다. 이후의 읽기는 사용자 변경과 무관하다. UMA가 권하는 "한 번 읽고 지역 변수로 복사" 패턴이 바로 이것이다 [UMA].

### 2.5 객체 수명: 유형별 상태 기계

공식 문서에 명시된 전이만 적었다.

**커널 객체(Ob)** [LC] [OH]

```
create ─▶ alive(ref=1)
alive ─open▶ ref+1, handles+1        alive ─close▶ handles−1 (ZwClose)
alive ─ref▶ ref+1                    alive ─deref▶ ref−1 (ObDereferenceObject)
handles=0 & temporary ─▶ 이름 공간에서 이름 제거(포인터로는 계속 접근 가능)
ref=0 ─▶ freed
permanent: 객체 관리자가 참조 하나를 쥐고 있다 → ZwMakeTemporaryObject 전까지 해제되지 않음
```

**IRP** [EX] [SDV-IAF]

```
allocate(IoAllocateIrp | I/O 관리자) ─▶ stack 설정(IoGetNextIrpStackLocation)
─▶ dispatched(IoCallDriver) ─▶ [pending] ─▶ completing(IoCompleteRequest)
─▶ 완료 루틴(상위부터, 성공·실패·취소 모두) ─▶ freed(할당한 쪽이 해제)
규칙: IoFreeIrp는 IoAllocateIrp로 할당한 IRP에만 쓴다(SDV IoAllocateFree)
```

**MDL**: 기존 시나리오 `mm-mdl-lifecycle`(출처 9단계)이 다룬다.

```
allocate(IoAllocateMdl) ─▶ locked(MmProbeAndLockPages, try/except)
─▶ mapped(MmGetSystemAddressForMdlSafe, NULL 검사)
─▶ unlocked(MmUnlockPages가 매핑도 해제) ─▶ freed(IoFreeMdl, 체인은 각각)
```

**핸들**: open → (복제 시 권한은 줄일 수만 있음) → close. 사용자 핸들은 신뢰하지 않고, 사적인 핸들에는 OBJ_KERNEL_HANDLE을 쓴다 [SEC] [OH].

**시스템 버퍼(BUFFERED)**: I/O 관리자가 할당하고, IoCompleteRequest까지 유효하며, 복사한 뒤 I/O 관리자가 해제한다 [BIO].

**락·IRQL**: acquire가 IRQL을 올리고 release가 되돌린다. 기존 시나리오 `ke-spin-lock`이 다룬다.

### 2.6 실행 문맥

| 루틴 | IRQL | 스레드 문맥 | 사용자 주소 | 근거 |
|---|---|---|---|---|
| DriverEntry, AddDevice, Unload, 대부분의 디스패치 | PASSIVE | 디스패치는 요청자의 스레드(임의 스레드) | 최상위 드라이버의 디스패치에서만 요청 프로세스 문맥이 보장된다 | [HP] [NEI] |
| IoCompletion(상위 드라이버) | ≤ DISPATCH | 임의 | 사용 불가 | [HP] |
| StartIo, DPC, 타이머 DPC, Cancel | DISPATCH | 임의 | 사용 불가. 페이지드 풀 접근도 불가 | [HP] [VAS] |
| ISR | DIRQL | 임의 | 사용 불가 | [HP] |

METHOD_NEITHER는 "only if the driver is guaranteed to be running in the context of the thread that originated the I/O control request"일 때만 쓸 수 있고, 그 조건은 최상위 드라이버만 만족한다 [NEI].

**결론**: `U.ptr`의 유효성은 데이터 자체가 아니라 **그 데이터를 쓰는 단계의 문맥**이 정한다. 그래서 문맥은 단계(activity)의 속성이어야 하고, 유효성은 둘을 조합해 계산해야 한다.

### 2.7 연구·도구가 위험하다고 보는 지점(싱크)

- **POPKORN**(ACSAC 2022): 오염 분석과 기호 실행으로 드라이버 212개를 분석해 27개 드라이버에서 버그 38건을 찾았다. 위험 API는 **임의 메모리 읽기·쓰기**(MmMapIoSpace, ZwMapViewOfSection)와 **프로세스 관리**(ZwOpenProcess) 계열이다 [POP] [OUT]. **공개 분석 코드로 확인했다**: `angr_full_blown.py`는 이 세 함수만 import에서 찾는다(`find_symbol("MmMapIoSpace")` 등). 오염 입력은 `IRP.AssociatedIrp.SystemBuffer`, `Type3InputBuffer`, `InputBufferLength`, `OutputBufferLength`, `IoControlCode`를 기호 값으로 둔 것이다. 싱크 인자가 기호 값이면(예: MmMapIoSpace의 `PhysicalAddress`와 `NumberOfBytes`, ZwOpenProcess의 `ClientID`) 사용자 통제로 판정한다 [POPC]. 추적 모델의 W7 싱크 목록은 이 세 함수로 한정한다.
- **IOCTLance**: 버퍼 입력 포인터를 공격자 통제 루트로 표시한다. 탐지 유형은 물리 메모리 매핑, 통제 가능한 프로세스 핸들, 버퍼 오버플로, 널 역참조, 통제 가능한 주소 읽기·쓰기, 임의 셸코드 실행, wrmsr·out, 위험한 파일 조작이다 [IOCL] [CEN].
- **Windows IOCTL Census**(2026): 서명된 드라이버 27,087개, 제어 코드 3.1M개를 분석했다. "a single unchecked length on the buffer behind one turns an unprivileged call into a kernel write." [CEN]
- **Bochspwn**: 시스템 콜 처리기가 사용자 메모리를 두 번 읽는 **double fetch**를 37건 이상 찾았다. Reloaded는 초기화되지 않은 커널 메모리를 사용자에게 복사하는 정보 노출을 70건 이상 찾았다 [BP].

**설계 함의**: 싱크는 "함수 노드"가 아니라 **함수의 특정 매개변수**다(예: MmMapIoSpace의 PhysicalAddress). 모델은 매개변수 단위 사실을 담아야 Q8에 답할 수 있다.

---

## 3. 기존 모델링 방법 비교

| 방법 | 잘 표현하는 것 | 가져올 것 | 버릴 것 |
|---|---|---|---|
| **위협 모델 DFD**(Microsoft) [TM] | 외부 개체, 프로세스, 데이터 저장소, 데이터 흐름, 신뢰 경계 | 외부 개체 = 구역, "드라이버가 외부 개체와 데이터를 주고받는 모든 지점은 취약할 수 있다" → 경계 통과 목록 | 시간 순서가 없다. 수명을 다루지 않는다 |
| **W3C PROV-DM** [PROV] | Entity, Activity, Agent와 used / wasGeneratedBy / wasInvalidatedBy / wasDerivedFrom / wasInformedBy / actedOnBehalfOf | **이 모델의 골격.** 객체·값 = Entity, 단계·호출 = Activity, 프로세스·드라이버 = Agent. 생성·사용·무효화가 곧 수명이고, 파생이 곧 입력 전파다 | RDF 직렬화는 필요 없다 |
| **syzkaller syzlang** [SYZ] | 자원의 생산자·소비자, in/out/inout 방향, `len[]`로 길이와 버퍼 연결 | 매개변수 방향, **길이와 버퍼의 연결**(`U.len`이 어느 버퍼를 재는가), 자원 순서 제약(open→ioctl→close) | 퍼징용 생성 규칙 |
| **Code Property Graph**(Joern) [CPG] | 제어 흐름과 데이터 의존을 한 그래프에 다른 라벨로 둔다 | 제어 간선과 데이터 간선을 **같은 노드 위의 다른 층**으로 둔다는 원칙 | 문장 단위 AST. 이 맵은 문서 수준이다 |
| **SAL / driverspecs** [SAL] [IRQLA] | `_In_`/`_Out_`, `_IRQL_requires_max_`, `_IRQL_raises_`, `_Acquires_lock_`, `_Releases_lock_` | 함수 계약의 **기계 판독 가능한 근거**. 방향, IRQL, 락 효과 | 헤더가 로컬에 없다(6장) |
| **SDV DDI 준수 규칙** [SDV-IAF] | "IoFreeIrp는 IoAllocateIrp로 할당한 IRP에만" 같은 수명·순서 규칙과 적용 DDI 목록 | 수명 상태 기계의 **출처 있는 전이 규칙**. DDI 문서 메타데이터 `req.ddi-compliance`에 규칙 이름이 있다 | 검사기 내부 |
| **UML 시퀀스 + 상태 기계** | 수명선, 활성 구간, 상태 전이 | 투영(8장)의 참고 형태 | 데이터 모델이 아니라 표기법 |

**정리**: PROV로 골격(누가 무엇을 쓰고 만드는가)을 세우고, DFD의 구역·경계, syzlang의 방향·길이 연결, SAL·SDV의 계약·수명 규칙을 사실의 출처로 붙인다.

---

## 4. 정보 모델 초안

### 4.1 설계 원칙

1. **타입과 인스턴스를 분리한다.** 현재 맵의 노드(IRP, SystemBuffer)는 *타입*이다. 수명과 출처는 *인스턴스*의 성질이다("이 IOCTL의 이 IRP", "이 호출의 입력 버퍼"). 시나리오는 자기 인스턴스를 선언하고, 인스턴스는 타입 노드를 가리킨다. 지금의 표 지도는 타입 색인으로 남는다.
2. **세 층을 둔다.**
   - 제어 층: Activity → Activity(`call`, `dispatch`, `callback`, `queue`, `complete`)
   - 데이터 층: Activity가 Entity를 `use`/`generate`/`invalidate`하고, Entity가 Entity에서 `derive`(capture, map, resolve)한다
   - 문맥 층: Activity는 Context(모드, PreviousMode, 스레드, IRQL, 프로세스)에서 실행되고, Entity는 구역(zone)에 산다
3. **경계는 작성하지 않고 계산한다.** Activity의 모드가 바뀌거나 Entity가 다른 구역의 Entity에서 파생되는 지점이 경계 통과다. 작성자가 선을 긋지 않으므로 일관성이 유지된다.
4. **신뢰 = 출처 + 검증 사실.** 검증은 사실을 덧붙이고, 캡처는 새 인스턴스를 만든다(2.4).
5. **모든 사실은 문장 단위 출처를 가진다.** 기존 `statements[]`와 시나리오 `source`/`quote` 구조를 그대로 확장한다.
6. **타입 수준 사실로 인스턴스 사실을 제안하고, 사람은 확인만 한다.** 매개변수 방향, IRQL, DDI 규칙, IRP 필드 출처 표가 제안의 근거다.

### 4.2 스키마 (YAML 초안)

> 확정본은 [TRACE-SCHEMA.md](TRACE-SCHEMA.md)다. 초안에서 바뀐 점은 5.9장에 정리했다.

```yaml
scenario:
  id: ioctl-neither
  agents:                       # PROV Agent: 책임 주체
    app:  { kind: process, zone: U, privilege: "앱 컨테이너 | 표준 사용자 | 관리자" }
    io:   { kind: component, node: "I/O Manager" }
    drv:  { kind: driver, node: afd.sys, top_level: true }
  instances:                    # PROV Entity: 이 시나리오의 값·객체
    h:      { type: HANDLE,      origin: U.handle, by: app }
    code:   { type: IoControlCode, origin: U.code }
    inptr:  { type: Type3InputBuffer, origin: U.ptr, points: inmem }
    inmem:  { type: "입력 버퍼 내용", origin: U.mem, zone: U }
    inlen:  { type: InputBufferLength, origin: U.len, measures: inmem }   # syzlang len[]
    fo:     { type: FILE_OBJECT, origin: K.obj }
    irp:    { type: IRP, origin: K.own, zone: nonpaged, family: irp }
  steps:                        # PROV Activity
    - id: s1
      do: NtDeviceIoControlFile
      by: app
      context: { mode: kernel, previous: user, thread: requester, irql: PASSIVE }
      control: { from: DeviceIoControl, kind: syscall }
      ops:
        - { op: resolve, from: h, to: fo, access_mode: UserMode, source: "kernel/previousmode.md" }
        - { op: create,  what: irp, source: "kernel/example-i-o-request---the-details.md" }
    - id: s2
      do: AfdDispatchDeviceControl
      by: drv
      context: { mode: kernel, previous: user, thread: requester, irql: PASSIVE }
      control: { from: IoCallDriver, kind: dispatch, via: DRIVER_OBJECT.MajorFunction }
      ops:
        - { op: read, what: [code, inptr, inlen], from: irp }
        - { op: probe, what: inmem, when: "RequestorMode != KernelMode", source: "kernel/errors-in-referencing-user-space-addresses.md" }
        - { op: read, what: inmem }
```

- `ops`의 동사는 2.4의 어휘만 쓴다. 각 op에는 `when`(조건)과 `source`(출처)를 붙일 수 있다.
- 갈래(`variants`)를 지원한다. 예: `method: BUFFERED | DIRECT | NEITHER`. 지금 `ioctl` 시나리오 7단계는 세 방식을 한 단계에 섞어 적었는데(5.1), 이것은 갈래로 나눠야 한다.
- 기존 `state` 표는 인스턴스 상태로 옮긴다. 예: `state: { 섹션핸들: 닫힘 }` → `h_section: closed`.

### 4.3 모델이 계산하는 것(파생 규칙)

아래 결과는 작성하지 않고 모델이 계산한다. 각 규칙은 공식 문서의 요구에서 나왔다.

| # | 파생 | 정의 | 근거 |
|---|---|---|---|
| D1 | 경계 통과 | Activity의 모드·PreviousMode가 바뀌거나, 다른 구역 Entity에서 `derive`/`read`하는 지점 | [SEC] |
| D2 | 인스턴스 상태 | 유형별 상태 기계(2.5)에 ops를 차례로 적용한 결과 | [LC] [EX] |
| D3 | 오염 전파 | `U.*`에서 `derive`(capture 제외한 map, resolve, read→write)로 이어진 인스턴스. capture는 `K.copy`로 끊는다 | [UMA] |
| W1 | 검증 없는 사용자 포인터 사용 | `U.ptr`/`U.mem`을 `read`/`write`하는데, 앞에 같은 인스턴스의 `probe`가 없고, 조건이 RequestorMode=User | [ERR] |
| W2 | double fetch | 같은 `U.mem` 인스턴스를 capture 없이 두 번 이상 `read` | [UMA] [BP] |
| W3 | 문맥 밖 사용자 주소 | `U.ptr`/`U.mem`을 `thread ≠ requester` 문맥에서 사용 | [VAS] [HP] |
| W4 | 접근 모드 불일치 | `U.handle`을 `resolve`하면서 `access_mode: KernelMode`, 또는 `U.*`를 Zw 호출 인자로 전달 | [ObRef] [PM] |
| W5 | 수명 불균형 | 시나리오 끝에서 `create`/`ref`/`open`이 짝 없이 남음(`escapes`로 명시한 경우 제외) | [LC] |
| W6 | 길이 미검사 | `U.len`이 `measures`하는 버퍼를 `check.len` 없이 읽고 씀 | [SIZE] |
| W7 | 싱크 도달 | D3로 오염된 인스턴스가 싱크 매개변수(예: MmMapIoSpace.PhysicalAddress)에 들어감 | [POP] [IOCL] |
| W8 | 출력 미초기화 | `copyout` 대상 버퍼가 `zero`나 전체 `write` 없이 커널 할당분에서 나옴 | [IOSEC] [BP] |

W1~W8은 "이 시나리오가 이런 실수를 *보여 주는* 지점"을 표시하는 학습용 표지다. 실제 드라이버에 버그가 있다는 판정이 아니다.

---

## 5. 검증: 시나리오를 모델로 옮기기

기존 `_data/kernel_map.yml`의 세 시나리오를 4장의 모델로 직접 옮겨, Q1~Q8에 답할 수 있는지 확인했다. 표는 단계별 요약이다.

### 5.1 `ioctl`: DeviceIoControl → afd.sys (BUFFERED와 NEITHER 갈래)

| 단계 | 제어 | 문맥 | ops (BUFFERED) | ops (NEITHER) | 경계·파생 |
|---|---|---|---|---|---|
| 1 | DeviceIoControl | U | `h`, `code`, `inmem`, `inlen` 생성(app) | 같음 | – |
| 2~3 | ntdll → syscall → KiSystemCall64 | K, prev=U, 요청 스레드 | – | – | **B1** (D1) |
| 4~5 | NtDeviceIoControlFile → IopXxxControlFile | K, prev=U | `resolve h→fo`(UserMode, 접근 검사) | 같음 | **B2·B3**. `fo`는 `K.obj` |
| 6 | IopXxxControlFile | 〃 | `create irp`, `irp.code ← code`, `irp.len ← inlen` | 같음 | `irp` 상태: allocated |
| 7 | IopXxxControlFile | 〃 | `create sysbuf`, **`capture inmem→sysbuf`** | `irp.Type3InputBuffer ← inptr`(검증 없음) | BUFFERED: 오염이 `K.copy`로 끊김. NEITHER: `U.ptr` 그대로 |
| 8 | IoCallDriver → MajorFunction[0x0E] | 〃 | `dispatch via DRIVER_OBJECT.MajorFunction` | 같음 | **B3** |
| 9 | AfdDispatchDeviceControl | K, 요청 스레드(최상위) | `check.len`? `read sysbuf` | `probe inmem`? `read inmem` ×N | BUFFERED: W6 후보. NEITHER: W1·W2 후보, W3은 해당 없음(최상위) |
| 10 | IoCompleteRequest | 〃 | **`copyout sysbuf→outmem`**(I/O 관리자, Information 바이트) | 출력은 드라이버가 이미 `write outmem` | **B5**. W8 후보 |

질문별 결과:

- **Q1** 제어 순서와 dispatch 경유(MajorFunction)가 구분된다.
- **Q2** 문맥 열 덕분에 9단계의 사용자 포인터 사용이 "요청 스레드 + 최상위 드라이버" 조건에서만 유효하다는 점이 보인다.
- **Q3** `inmem`이 BUFFERED에서는 7단계 capture로 `K.copy`가 되고, NEITHER에서는 9단계까지 `U.mem`으로 남는다. 두 갈래를 나란히 놓으면 차이가 한 칸으로 보인다.
- **Q4** I/O 관리자 몫(접근 검사, capture, copyout)과 드라이버 몫(길이, probe)이 op의 주체(`by`)로 갈린다.
- **Q5** `irp`: 6단계 allocated → 8단계 dispatched → 10단계 completing. 해제는 I/O 관리자가 한다(할당한 쪽).
- **Q6** NEITHER 갈래에서 같은 `inmem`을 두 번 읽으면 W2가 계산된다.
- **Q7** ops가 단계의 동작이다.
- **Q8** afd 핸들러가 MmMapIoSpace를 부르지는 않으므로 W7은 없다. 기존 노트의 "AFD IOCTL 74개 중 62개가 NEITHER"는 갈래 선택 근거로 쓰되, 출처를 보강해야 한다.

**발견한 데이터 문제**

- 현재 7단계는 세 방식을 한 단계에 섞어 적었다. 갈래로 나눠야 한다.
- 4~6단계 `IopXxxControlFile`은 비공개 함수라 공식 문서 근거가 없다. 문서화된 동작(I/O 관리자가 하는 일)과 내부 함수 이름을 분리해, 이름은 "PDB 심볼에서 확인" 같은 근거 등급으로 표시한다.

### 5.2 `ob-handle-to-pointer`: 핸들 → 객체 포인터

| 단계 | ops | 파생 |
|---|---|---|
| 1 | `h`(`U.handle`)가 IOCTL 버퍼에 담겨 도착 | 문맥: 핸들을 만든 프로세스여야 함 [OH] |
| 2 | `read irp.RequestorMode` → `access_mode` 결정 | – |
| 3 | `resolve h→obj (access_mode, DesiredAccess)` + `check.access` | 갈래 `access_mode: KernelMode`이면 **W4** |
| 4 | `check.type (ObjectType)` | ObjectType=NULL 갈래면 타입 혼동 표지 |
| 5 | `ref obj` | `obj` 상태: ref+1 |
| 6 | `check.owner (FILE_OBJECT.DeviceObject)` → `read FsContext` | 소유 검사 생략 시 표지 [FVOH] |
| 7 | `deref obj` | 수명 균형 → W5 없음 |

- Q4·Q5가 명확해진다. 지금은 "검증한다"는 문장만 있지만, 모델에서는 `check.access`가 없거나 KernelMode인 갈래를 **계산된 표지**로 보여 줄 수 있다.
- 이 시나리오는 블로그의 access mode mismatch 글과 같은 내용을 근거 있는 갈래로 표현하는 첫 예가 된다.

### 5.3 `mm-mdl-lifecycle`: MDL 수명

| 단계 | ops | MDL 상태 | 사용자 버퍼 |
|---|---|---|---|
| 1~2 | `create mdl (describes: ubuf)`, `write irp.MdlAddress` | allocated | `U.mem` |
| 3~4 | `probe+lock ubuf` (try/except) | locked | 잠김(상주) |
| 5~6 | `map mdl→sysva` (NULL 검사) | mapped | `sysva`는 `K.alias` ← `U.mem` |
| 7 | `unlock` (매핑 함께 해제) | unlocked | – |
| 9 | `free mdl` | freed | – |

- 기존 `state` 표(9단계 전부)가 이미 인스턴스 상태 기록이라 그대로 옮겨진다. **현재 데이터와 가장 잘 맞는 유형**이다.
- **열린 질문**: `K.alias`는 사용자 물리 페이지와 같은 페이지를 가리키므로, 사용자 스레드가 내용을 계속 바꿀 수 있다고 추론된다. 그렇다면 W2(double fetch)가 DIRECT 방식에도 적용된다. 하지만 이 연구에서 읽은 문서 중에는 이를 명시한 곳이 없다. 출처를 찾기 전까지 모델은 `K.alias`의 내용을 "사용자 변경 가능(추론, 출처 필요)"으로 표시한다.

### 5.4 검증 결론

- 세 시나리오 모두 Q1~Q8에 답할 수 있었다. 갈래(variants)와 문맥 열이 결정적이었다.
- 기존 YAML의 `source`/`quote`/`state`는 그대로 재사용할 수 있다. 새로 써야 하는 것은 `instances`, `ops`, `context`다.
- 단계를 함수 노드 목록으로 적던 방식은 "누가 무엇을 하는가"를 담지 못한다. ops가 그 빈자리를 채운다.


### 5.5 G6-a 레지스트리: 사용자 이름이 구성 저장소에 닿는 경로 (`registry-open`)

| 단계 | 주체 | 문맥 | ops | 계산된 경계 |
|---|---|---|---|---|
| call | 앱 | U | `pass name → NtOpenKey` | – |
| syscall | 시스템 서비스 | K, prev=U | `probe name`, `capture name → kname` | B1, DATA(name: probe·capture가 사용 전) |
| parse-user | 객체 관리자 | 〃 | `read kname` | B10(파스 루틴은 객체 관리자가 부르는 콜백) |
| kcb | 구성 관리자 | 〃 | `create kcb`, `read cell`, `check.access cell` | **B8**(구성 저장소 값이 커널로) |
| handle | 객체 관리자 | 〃 | `create body`, `open body`, `create hkey`, `return hkey → 앱` | B5 |

- **Q3**: 사용자가 통제하는 것은 경로 이름(`U.mem`)뿐이고, 캡처 뒤에는 `K.copy`로 끊긴다. 하이브 셀 내용은 사용자 값이 아니라 `CFG`다. 모델이 두 가지를 다른 경계(DATA와 B8)로 구분한다.
- **Q4**: 경로 이름의 검사(probe, capture)는 시스템 서비스가 하고, 키 접근 검사는 구성 관리자가 한다.
- **오류 갈래 `driver-zw`**: 드라이버가 IOCTL로 받은 경로를 그대로 `ZwOpenKey`에 넘긴다. ZwOpenKey는 "ignores the security information in the structure that the ObjectAttributes parameter points to"이고 [ZWOK], Zw 경로는 PreviousMode를 KernelMode로 만든다 [PM]. 모델은 **W4**를 계산한다. B9(Zw 재진입)는 경계 목록에 따로 두지 않고 W4로 드러난다.
- **근거 한계**: NtOpenKey 내부(파스 루틴, KCB, 셀 읽기)는 공식 문서가 없어 `basis: book`(Windows Internals)으로 표시했다. NtOpenKey가 인자를 프로브·캡처한다는 것은 [PM]에서 추론했다(`basis: inferred`).
- **스키마 변경**: 구성 저장소 출신 값을 위해 `CFG` 출처와 B8 계산을 넣었다. 객체 관리자가 타입별 루틴을 부르는 것도 `ctl.kind: callback`으로 충분했다.

### 5.6 G6-b 콜백: 커널이 드라이버를 부르는 방향 (`process-notify`)

| 단계 | 주체 | 문맥 | ops |
|---|---|---|---|
| register | 드라이버 | 시스템 스레드, PASSIVE | `register reg` |
| create | 드라이버(콜백) | **생성하는 스레드**, prev=U | 프로세스 관리자가 `create info`, `put image·status → info`, 드라이버가 `read image` |
| block | 드라이버 | 〃 | `check.value image`, `write status` |
| exit | 드라이버(콜백) | 〃 | CreateInfo = NULL |
| remove | 드라이버 | 시스템 스레드 | `unregister reg` |

- 콜백 문맥은 **콜백 종류마다 문서가 다르게 정한다.** 프로세스 생성 콜백은 "새 프로세스를 만든 스레드의 컨텍스트"이고 [PSN], 객체 Pre 콜백은 "called at PASSIVE_LEVEL in an arbitrary thread context with normal kernel APCs disabled"이다 [OBPRE]. 그래서 **문맥을 자동으로 상속하는 규칙은 만들 수 없다.** 콜백 단계는 작성자가 `ctx`를 명시하고, 모델은 단계 순서로만 문맥을 물려준다. 이것이 G6-b의 결론이다.
- **입력의 간접 통제**: 실행 파일 이름은 생성하는 프로세스가 고르지만, 문서는 이것을 "사용자 입력"이라고 부르지 않는다. 문서가 말하는 것은 FileOpenNameAvailable이 FALSE면 부분 이름일 수 있으니 정확한 경로로 가정하지 말라는 것이다 [PSINFO]. 그래서 `U.via`(간접 통제) 출처를 새로 두고 `because`를 필수로 했다.
- **CreationStatus 쓰기**: "Drivers can change this value to an error code to prevent the process from being created." [PSINFO]. 드라이버가 커널 값을 바꿔 결과를 정하는 동작은 `write`로 충분했다. 객체 Pre 콜백의 DesiredAccess처럼 "줄일 수만 있는" 쓰기는 `restrict`로 구분한다 [OBPRE].
- **오류 갈래 `no-remove`**: 등록을 풀지 않고 끝나면 `reg` 카운터가 남아 **W5**가 계산된다. 문서는 언로드 전에 Remove=TRUE로 제거하라고 한다.
- 문서의 모범 사례(레지스트리 호출 금지, 사용자 모드 서비스 호출 금지, 블로킹·IPC 금지)는 단계의 설명에 둔다. 이것을 규칙으로 만들려면 호출 대상의 IRQL·블로킹 성질이 필요하다(6.1장의 헤더 추출이 그 재료다).

### 5.7 G6-c 인터럽트와 DPC: 임의 문맥 (`custom-dpc`)

| 단계 | 문맥 | ops | 계산된 경계 |
|---|---|---|---|
| init | 시스템 스레드, PASSIVE | `create dpc` | – |
| isr | **임의 스레드·임의 프로세스, DIRQL**, `ctl: interrupt` | `read reg`(HW), `queue dpc` | B6, B7 |
| run | **DISPATCH**, `ctl: queue via KeInsertQueueDpc` | `run dpc`, `write sysbuf` | – |
| complete | 〃 | – | – |

- "A DpcForIsr or CustomDpc routine is called in an arbitrary DPC context at IRQL DISPATCH_LEVEL." [DPC]. "can neither access nor allocate pageable memory, and they cannot wait" [DPCG].
- **W3 확인**: 오류 갈래 `user-in-dpc`는 디스패치 루틴(요청자 문맥)에서 사용자 버퍼를 프로브한 뒤, DPC에서 그 버퍼에 쓴다. 프로브는 했으므로 W1은 없고, 문맥이 `process: arbitrary`, `irql: DISPATCH`라서 **W3**이 계산된다. 사용자 주소의 유효성이 데이터가 아니라 **쓰는 단계의 문맥**으로 정해진다는 2.6장의 결론이 계산으로 확인됐다.
- DPC 문서는 "arbitrary thread context"가 아니라 "arbitrary DPC context"라고 쓴다. 모델은 이것을 `thread: arbitrary`, `process: arbitrary`로 적는다. 사용자 주소를 쓰면 안 된다는 직접 문장은 DPC 문서에 없고, [VAS]와 [HP]의 문맥 표에서 나온다.
- 장치 값(`HW`)이 커널로 들어오는 지점이 B7로 계산된다. 위협 모델 문서가 장치를 외부 개체로 다루는 것과 맞다 [TM].
- 큐 상태: `queue`가 +1, `run`이 −1이다. 이미 큐에 있는 DPC를 다시 넣으면 FALSE를 반환하고 아무 일도 하지 않는다는 규칙은 아직 모델에 없다.

### 5.8 G6-d MDL 별칭의 사용자 변경 가능성: **미확인(추론)으로 확정**

읽은 문서들:

- MmProbeAndLockPages: 잠금은 "This ensures the pages cannot be freed and reallocated while a device driver (or hardware) is still using them."이고, "This routine does not provide any guarantees about the virtual address that describes these pages"이다 [PFL]. **상주만 보장하고 내용 변경에 대해서는 말하지 않는다.**
- Using MDLs: 원래 VA는 "a user address that can be used only in its original context and can be deleted at any time."이다 [MDLD]. 시스템 매핑이 같은 물리 페이지를 가리킨다는 문장이나, 사용자가 계속 쓸 수 있다는 문장은 없다.
- Using Direct I/O: 공유, 잠금, 사용자 변경 모두 언급하지 않는다.
- Tampering with data: "any control structure shared between user-mode and kernel-mode components may be modified by the user-mode component while it is in use by the kernel-mode component." 그리고 "Note that validating the data by itself is not enough."다 [TAMP]. MDL을 직접 언급하지는 않는다.
- User-mode accessors: 다른 스레드가 커널 접근 사이에 같은 사용자 메모리를 바꿀 수 있다고 경고하지만, MDL 매핑은 다루지 않는다 [UMA].

**결론**: 공식 문서에서 명시 문장을 찾지 못했다. 모델은 `K.alias`의 변함 성질을 `live: inferred`(근거: [MDLD], [TAMP])로 표시하고, 이 성질에서 나온 W2는 메시지에 "(변경 가능성은 추론)"을 붙인다. 화면은 이 표지를 문서 근거 표지와 구분해서 보여 줘야 한다.

### 5.9 스키마 확정: 초안(4.2)에서 바뀐 점

| 바뀐 점 | 이유 |
|---|---|
| `context` → `ctx`, 단계 사이 상속 | 단계마다 다섯 값을 반복하면 작성 오류가 생긴다. 바뀌는 값만 적는다 |
| `ctx.process` 추가 | W3은 스레드 종류만으로는 부족하다. 사용자 메모리의 `owner`와 실행 프로세스를 비교해야 한다(5.7) |
| `thread: creator` 추가 | 프로세스 생성 콜백의 문맥(5.6) |
| `U.via` 출처 추가 | 간접 통제 값(5.6) |
| `describes` | MDL이 사용자 버퍼를 기술한다. `map`의 파생이 사용자 버퍼까지 이어져야 입력 추적이 끊기지 않는다 |
| `live: inferred` + `because` | 근거 등급을 값 성질에도 적용한다(5.8) |
| `escapes`, `scope: local` | 수명이 추적 밖으로 이어지는 객체와 지역 값을 W5에서 뺀다. 근거 없는 해제 단계를 지어내지 않기 위해서다 |
| `basis: doc·inferred·symbol·book` | 비공개 함수(IopXxxControlFile, CmpParseKey)와 책 근거를 공식 문서와 구분한다(5.1, 5.5) |
| op `register`·`unregister`·`queue`·`run`·`lock`·`unlock`·`map`·`unmap`·`restrict`·`put`·`pass` | 콜백, DPC, MDL 시나리오에서 필요했다 |
| 갈래에 `mistake: true`와 `expect` | 학습용 오류 갈래를 실제 동작과 구분하고, 계산 결과를 데이터로 고정한다 |
| W9(해제 후 사용), W10(타입 없는 핸들 해석), W11(잠금·매핑이 남은 채 해제) 추가 | 5.2와 5.3의 표지 후보를 규칙으로 만들었다 |
| 경계 B10(콜백) 추가, B2·B9는 계산하지 않음 | B2(장치 열기)는 이 파일럿에 없고, B9(Zw 재진입)는 W4로 드러난다 |

### 5.10 G7 결과: 파일럿을 데이터와 계산으로 옮김

| 산출물 | 내용 |
|---|---|
| `_data/kernel_trace.yml` | 추적 6개, 갈래 17개, ops 172개. 파일럿 3개(ioctl 5갈래, ob-handle-to-pointer 4갈래, mm-mdl-lifecycle 2갈래)와 G6 검증 3개 |
| `assets/kernel-map/trace.js` | DOM 없는 순수 모듈. 검증(`validate`), 계산(`analyze`), 투영(8장) |
| `tools/check-kernel-trace.cjs` | 실제 빌드 산출물로 검사: 스키마, 노드 이름 해석(맵 `lookup.resolve`), 시나리오 id, 갈래별 표지 = `expect` |
| `tools/test/kernel-trace.test.cjs` | 16개 테스트. W1~W11 규칙마다 양성·음성, 경계 계산, 갈래 비교, 검증 오류, 문맥 상속, 타입 색인 |
| `_plugins/glossary.rb` | `/assets/kernel-map/trace.json` 내보내기(약 24 KB) |
| CI | 두 검사를 `pages-deploy.yml`에 추가 |

- 기존 맵(`kernel_map.yml`, `model.js`, 뷰어)은 바꾸지 않았다. 기존 테스트 22개와 `check-kernel-map.cjs`도 그대로 통과한다.
- 정상 갈래 10개는 표지 0개, 오류 갈래 7개는 각각 기대한 표지 하나씩(W2, W3, W4 ×2, W5 ×2, W6, W10, W11)을 계산한다.
- ioctl 파일럿에서는 "드라이버"를 afd.sys가 아닌 일반 최상위 드라이버로 바꿨다. 오류 갈래를 afd.sys의 실제 동작으로 오해하게 만들지 않기 위해서다. 맵 시나리오와는 `scenario: ioctl`로 연결된다.
- 경계 장부는 데이터 경계마다 그 값과 **조상 인스턴스**에 대한 검사를 모으고, 사용 전에 했는지 표시한다. 예: NEITHER 갈래에서 I/O 관리자가 `inbuf`를 IRP에 넣는 시점에는 검사가 없고(드라이버의 probe·capture는 "사용 후"로 표시), 드라이버가 읽는 시점에는 probe·capture가 앞선다. 문서의 "The I/O manager does no validation whatsoever"가 계산 결과로 보인다.

---

## 6. 데이터 출처와 자동화 가능성 (저장소 실측)

2026-12-16 로컬 빌드 기준이다. 측정 스크립트는 노트와 `data.json`을 직접 읽었다.

| 출처 | 양 | 모델에서 쓰는 곳 | 상태 |
|---|---:|---|---|
| 노트 매개변수 표(Learn DDI의 `[in]`/`[out]`) | 함수 1,226개, 매개변수 3,319개. in 1,813 · out 383 · in,out 291 · optional 395 · 방향 없음 403 | op `read`/`write` 제안 | 있음 |
| 매개변수 → 타입 링크 | 함수 159개의 함수→타입 쌍 311개. 기존 흐름 간선과 겹치는 것은 11개 | `uses` 후보 | **부족.** 매개변수 *형식*이 노트에 없다 |
| IRQL 요구사항 | 함수 1,137개 | 문맥 제약, W3 | 있음(값이 자유 문장 섞임: "See Remarks" 53건 등) |
| DDI 원본 메타데이터 `req.ddi-compliance` | IoAllocateIrp 18개 규칙, ObReferenceObjectByHandle 3개 규칙(표본 2건 확인) | 수명 전이 규칙의 출처 | **미수집.** 가져오기 도구 확장 필요 |
| SAL 주석(`_In_reads_bytes_`, `_IRQL_raises_`, `_Acquires_lock_`) | WDK 헤더 필요 | 방향, 길이 연결, 락 효과 | **로컬에 커널 헤더 없음**(SDK 헤더만 있음). README의 NuGet 절차로 받아야 함 |
| 시나리오 | 40개 310단계. 출처 289단계, `state` 54단계 | 인스턴스·ops의 바탕 | 있음 |
| 공식 개념 문서 | 2장 표들(IRP 필드 출처, 수명 기계, 문맥 표) | 타입 수준 사실 | 손으로 큐레이션, 약 30행 |

**결론**

- 방향과 IRQL은 자동으로 제안할 수 있다.
- 매개변수 형식(어떤 매개변수가 어떤 타입인가)이 가장 큰 공백이다. Learn DDI 원본 md에는 구문 블록이 없으므로(표본 2건 확인), WDK 헤더의 함수 선언을 파싱하는 경로가 가장 확실하다. 기존 `tools/wdk/extract_structs.py`를 함수 선언까지 확장하면 같은 헤더에서 형식과 SAL을 함께 얻는다.
- 인스턴스와 ops는 사람이 써야 한다. 다만 제안 덕분에 작성 비용은 "확인" 수준으로 줄어든다. 추정 규모는 시나리오당 인스턴스 4~8개, 단계당 ops 1~3개로 전체 약 600 ops다. 파일럿 6개의 실측은 추적당 ops 약 29개(갈래 포함)였다.

### 6.1 G7-c WDK 헤더에서 함수 선언 추출 (실측)

NuGet `Microsoft.Windows.WDK.x64` 10.0.26100.6584(README와 같은 빌드, 111 MB)에서 `km/wdm.h`, `ntddk.h`, `ntifs.h`만 꺼내 `tools/wdk/extract_funcs.py`로 시험했다. 표본은 wdm·ntddk·ntifs 선언 노트 1,248개 중 매개변수 표가 있는 1,178개에서 이름순으로 고르게 뽑은 함수에, 추적에 쓰는 함수 18개를 더한 53개다.

| 항목 | 결과 |
|---|---|
| 선언 찾음 | **50/53**. 못 찾은 3개는 매크로(KeAcquireSpinLock, IoAcquireRemoveLock)와 본문 있는 인라인(AppendTailList) |
| 매개변수 이름·순서가 노트와 일치 | **50/50** |
| 방향(in/out/in,out)이 노트와 일치 | **160/161**. 헤더에 SAL이 없는 1개(IoFreeMdl의 Mdl) 제외. optional까지 같은 것은 155/162 |
| 방향이 다른 1건 | ZwMapViewOfSection의 BaseAddress: 노트 `in,out`, 헤더 `_Outptr_result_bytebuffer_` |
| 매개변수 **형식** | 50/50 함수에서 얻음. 노트에는 없던 정보다(6장의 가장 큰 공백) |
| IRQL 주석 | 헤더에 있는 것 30/50. 그중 21개는 노트와 같은 뜻, 5개는 노트가 "See Remarks"나 "'>= DISPATCH_LEVEL'" 같은 자유 문장인 것을 헤더가 정확히 적은 경우, **4개는 실제로 다름**(IoCheckShareAccess, PsReferenceImpersonationToken: 문서 PASSIVE, 헤더 max APC. RtlGenerate8dot3Name, RtlUnicodeStringToOemString: 문서 < DISPATCH, 헤더 max PASSIVE) |
| 락 효과 | `_Acquires_lock_`, `_Releases_lock_`, `_Requires_lock_held_`를 스핀락 함수 3개에서 얻음 |

**결론**: 헤더 경로로 매개변수 형식과 SAL을 신뢰성 있게 얻을 수 있다. 노트와 헤더가 다른 4건은 어느 한쪽을 고르지 말고 **둘 다 출처와 함께 보여 줘야** 한다. 매크로와 인라인 함수는 따로 처리해야 한다. 아직 빌드에는 연결하지 않았다(9장).

---

## 7. 디자인 전 완료 조건: 결과

| # | 일 | 결과 |
|---|---|---|
| G6-a | 레지스트리 검증 | ✅ 5.5. `CFG`와 B8, Zw 오류 갈래의 W4 |
| G6-b | 콜백 검증 | ✅ 5.6. 콜백 문맥은 상속 규칙으로 정할 수 없고 단계에 명시한다. `U.via` 추가 |
| G6-c | DPC·ISR 검증 | ✅ 5.7. W3이 프로세스 문맥과 IRQL로 계산됨 |
| G6-d | MDL 별칭 변경 가능성 출처 | ✅ 5.8. **미확인(추론)으로 확정**, `live: inferred` |
| G7-a | 스키마 확정과 검사 규칙 | ✅ [TRACE-SCHEMA.md](TRACE-SCHEMA.md), `tools/check-kernel-trace.cjs`. 정상 갈래 표지 0 |
| G7-b | 파일럿 YAML, 계산, 테스트 | ✅ 5.10. 기존 `model.js`를 건드리지 않으려고 계산은 별도 모듈 `trace.js`에 뒀다 |
| G7-c | 헤더 함수 선언 추출 시험 | ✅ 6.1. 50/53 추출, 이름 50/50, 방향 160/161 |
| G8 | 투영 확정 | ✅ 8장 |

---

## 8. UI 아키텍처를 위한 입력: 투영(projection) 확정

디자인이 아니라 "모델에서 어떤 질의 결과를 보여 줘야 하는가"의 목록이다. 화면 형태는 정하지 않는다. 투영마다 `trace.js`의 함수가 하나씩 있고, 테스트로 결과 형태가 고정돼 있다.

| 투영 | 질의 (`trace.js`) | 결과 | 답하는 질문 |
|---|---|---|---|
| P1 **척추** | `spine(A)` | 단계마다 주체, 문맥(상속 반영), 제어 방식, ops, 그 단계의 경계와 표지, 출처·근거 등급 | Q1 Q2 Q7 |
| P2 **인스턴스 렌즈** | `lens(A, id)` | 인스턴스의 출처·오염 성질, 단계별 타임라인(op, 주체, 그 시점 카운터), 조상·자손, 관련 표지 | Q5 Q3 |
| P3 **경계 장부** | `ledger(A)` | 제어 경계(B1 B3 B4 B5 B6 B7 B10)와 데이터 경계(DATA B5 B7 B8). 데이터 경계마다 그 값과 조상에 대한 검사, 검사 주체, 사용 전후 | Q4 |
| P4 **입력 추적** | `inputs(A)` | 통제 가능한 값(사용자, 구성, 장치)마다 도달 인스턴스, 그것을 쓰는 단계, 싱크 도달 | Q3 Q6 Q8 |
| P5 **표지 목록** | `flags(A)` | W1~W11 코드, 단계, 인스턴스, 설명, 근거 문서. 추론에서 나온 표지는 메시지로 구분 | Q4 Q6 Q8 |
| P6 **타입 색인** | `typeIndex(defs, resolve)` | 맵 노드 id → 그 노드를 인스턴스나 단계로 쓰는 추적. 기존 맵에서 추적으로 들어가는 입구 | 탐색 진입점 |
| P7 **갈래 비교** | `compare(def, a, b)` | 단계별로 한쪽 갈래에만 있는 ops, 두 갈래의 표지 | Q3 Q4 Q6 (BUFFERED와 NEITHER의 차이 같은 것) |

**Q1~Q8 대응 (각 질문은 두 번 이내의 조작으로 답해야 한다)**

| 질문 | 1차 투영 | 보조 |
|---|---|---|
| Q1 제어 순서·계층·방식 | P1 | P3 제어 경계 |
| Q2 단계의 문맥 | P1 | P5 W3 |
| Q3 사용자 값의 전파 | P4 | P2, P7 |
| Q4 경계에서 누가 무엇을 검증하나 | P3 | P5 |
| Q5 인스턴스 상태·책임 | P2 | P5 W5 W9 W11 |
| Q6 double fetch | P5 W2 | P2 타임라인 |
| Q7 단계의 동작 | P1 ops | – |
| Q8 싱크 도달 | P4 sinks | P5 W7 |

**공통 선택 상태**는 `{trace, variant, step, instance}` 네 값이다. 모든 투영이 이 네 값의 함수다. 예: P2는 `(trace, variant, instance)`, P1에서 단계를 고르면 `step`이 바뀌고 P2·P3은 그 단계를 강조한다. 기존 맵과의 연결은 두 방향이다. 맵 노드에서 P6으로 추적을 찾고, 추적의 `do`·`node`에서 맵의 `#<nodeId>`로 돌아간다.

**화면이 지켜야 할 데이터 규칙** (디자인 제약)

1. 근거 등급(`doc`·`inferred`·`symbol`·`book`)과 `live: inferred`에서 나온 표지는 공식 문서 근거와 구분돼 보여야 한다.
2. `mistake` 갈래는 실제 동작이 아니라 학습용이라는 것이 항상 보여야 한다.
3. 표지는 버그 판정이 아니다. 근거 문서 링크와 함께 보여야 한다.
4. 노트와 헤더가 다른 사실(6.1의 IRQL 4건 같은 것)은 한쪽만 고르지 않는다.

---

## 9. 디자인 단계로 넘기는 것과 남은 데이터 작업

**디자인 단계의 입력**: 8장의 투영 P1~P7, 공통 선택 상태, 데이터 규칙 4개. 데이터는 `/assets/kernel-map/trace.json`과 `trace.js`로 이미 브라우저에서 쓸 수 있다. 새 화면은 기존 뷰어와 별도 페이지로 만들고, 기존 맵과는 P6과 `#<nodeId>` 링크로만 연결한다.

2026-12-17: 첫 화면 `/kernel-map/trace/`를 만들었다. 디자인은 [TRACE-UI.md](TRACE-UI.md)에 있다. 맵을 바꾸지 않기 위해 맵 → 추적 입구(P6)는 아직 없고, 추적 → 맵 링크만 있다.

**디자인과 병행할 수 있는 데이터 작업** (디자인을 막지 않음)

| 일 | 내용 |
|---|---|
| D-1 | 나머지 맵 시나리오(34개)를 추적으로 옮긴다. 우선순위: IRP 계열(io-*), 객체(ob-*), 동기화(ke-spin-lock 등). **2026-12-17 진행**: io-allocate-irp-lifecycle(W5·W9 갈래), ke-spin-lock(W5·W3), ob-object-lifecycle(W5 ×2), mm-io-space(W7: IOCTL 물리 주소), ps-system-thread(W5)를 옮겨 추적 11개가 됐다. 남은 맵 시나리오는 29개 |
| D-2 | `extract_funcs.py`를 빌드 데이터로 연결해 매개변수 형식·SAL·IRQL을 노트에 붙이고, op 작성 시 제안에 쓴다 |
| D-3 | DDI 원본의 `req.ddi-compliance`를 수집해 수명 규칙의 출처로 붙인다 |
| D-4 | 상태 기계 보강: IRP 취소·재사용, DPC 중복 큐잉(FALSE 반환) |
| D-5 | B2(장치 열기 접근 검사)가 들어가는 추적(io-legacy-device-object의 IoCreateDeviceSecure 등) |

---

## 출처

**Microsoft Learn (Windows 드라이버)**

- [TM] [Threat modeling for drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/driversecurity/threat-modeling-for-drivers)
- [SEC] [Windows security model for driver developers](https://learn.microsoft.com/en-us/windows-hardware/drivers/driversecurity/windows-security-model)
- [BUF] [Buffer descriptions for I/O control codes](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/buffer-descriptions-for-i-o-control-codes)
- [BIO] [Using buffered I/O](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/using-buffered-i-o)
- [IOSEC] [Security issues for I/O control codes](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/security-issues-for-i-o-control-codes)
- [SIZE] [Failure to check the size of buffers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/failure-to-check-the-size-of-buffers)
- [ERR] [Errors in referencing user-space addresses](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/errors-in-referencing-user-space-addresses)
- [PFR] [ProbeForRead](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-probeforread)
- [UMA] [User-mode accessors](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/user-mode-accessors)
- [NEI] [Defining I/O control codes](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/defining-i-o-control-codes) (METHOD_NEITHER 조건)
- [PM] [PreviousMode](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/previousmode)
- [LC] [Life cycle of an object](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/life-cycle-of-an-object)
- [OH] [Object handles](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/object-handles)
- [ObRef] [ObReferenceObjectByHandle](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-obreferenceobjectbyhandle)
- [FVOH] [Failure to validate object handles](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/failure-to-validate-object-handles)
- [VAS] [Virtual address spaces](https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/virtual-address-spaces)
- [UMKM] [User mode and kernel mode](https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/user-mode-and-kernel-mode)
- [EX] [Example I/O request – the details](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/example-i-o-request---the-details)
- [HP] [Managing hardware priorities](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/managing-hardware-priorities)
- [SAL] [SAL 2.0 annotations for Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/sal-2-annotations-for-windows-drivers)
- [IRQLA] [IRQL annotations for drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/irql-annotations-for-drivers)
- [SDV-IAF] [IoAllocateFree rule (WDM)](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/wdm-ioallocatefree)
- [TAMP] [Tampering with data](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/tampering-with-data)
- [PFL] [MmProbeAndLockPages](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprobeandlockpages)
- [MDLD] [Using MDLs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/using-mdls)
- [DPC] [Introduction to DPCs](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/introduction-to-dpcs)
- [DPCG] [Guidelines for writing DPC routines](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/guidelines-for-writing-dpc-routines)
- [ZWOK] [ZwOpenKey](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwopenkey)
- [PSN] [PsSetCreateProcessNotifyRoutineEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex) · [PCREATE_PROCESS_NOTIFY_ROUTINE_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pcreate_process_notify_routine_ex)
- [PSINFO] [PS_CREATE_NOTIFY_INFO](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_ps_create_notify_info)
- [OBPRE] [POB_PRE_OPERATION_CALLBACK](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nc-wdm-pob_pre_operation_callback) · [OB_PRE_CREATE_HANDLE_INFORMATION](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_pre_create_handle_information)
- [PSBP] [Windows kernel-mode process and thread manager](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-process-and-thread-manager) (콜백 모범 사례)
- DDI 원본 메타데이터: [MicrosoftDocs/windows-driver-docs-ddi](https://github.com/MicrosoftDocs/windows-driver-docs-ddi) (`req.irql`, `req.ddi-compliance`, `### -param X [in]`)

**모델링 방법**

- [PROV] [W3C PROV-DM](https://www.w3.org/TR/prov-dm/) (Recommendation, 2013-04-30)
- [SYZ] [syzkaller syscall description syntax](https://github.com/google/syzkaller/blob/master/docs/syscall_descriptions_syntax.md)
- [CPG] [Joern code property graph](https://docs.joern.io/code-property-graph/)

**연구**

- [POP] Gupta et al., [POPKORN: Popping Windows kernel drivers at scale](https://gts3.org/assets/papers/2022/gupta:popkorn.pdf), ACSAC 2022. 싱크 분류는 [Outflank의 요약](https://www.outflank.nl/blog/2023/12/14/mapping-virtual-to-physical-adresses-using-superfetch/) 재인용 [OUT]. 논문 본문 PDF는 텍스트 추출에 실패해 직접 확인하지 못했다.
- [POPC] POPKORN 공개 분석 코드: [angr_analysis/angr_full_blown.py](https://github.com/ucsb-seclab/popkorn-artifact/blob/main/angr_analysis/angr_full_blown.py) (싱크 3개와 기호 입력 확인)
- [IOCL] IOCTLance: [NTU 학위논문](https://tdr.lib.ntu.edu.tw/bitstream/123456789/88539/1/ntu-111-2.pdf), [CODE BLUE 2023 발표](https://codeblue.jp/2023/result/pdf/cb23%EF%BD%B0enhanced-vulnerability-hunting-in-wdm-drivers-with-symbolic-execution-and-taint-analysis%EF%BD%B0by-zeze-lin.pdf). 탐지 유형은 초록 기준
- [CEN] Bommarito, [The Windows IOCTL Census](https://arxiv.org/abs/2606.07732), 2026. 초록 기준
- [BP] Jurczyk & Coldwind, [Bochspwn (2013)](https://j00ru.vexillium.org/papers/2013/bochspwn.pdf), [Bochspwn Reloaded (2018)](https://j00ru.vexillium.org/papers/2018/bochspwn_reloaded.pdf). 건수는 저자 페이지·초록 기준

### 이 연구의 한계

- POPKORN의 싱크와 오염 입력은 공개 코드로 확인했다(2.7). IOCTLance와 Census는 아직 초록과 2차 요약으로만 확인했다. 그래서 W7은 POPKORN의 세 함수로 한정했다.
- MDL 별칭의 사용자 변경 가능성은 공식 문서로 확인하지 못했다(5.8). 모델은 추론으로 표시한다.
- 레지스트리 내부(파스 루틴, KCB, 셀)는 공식 문서가 없어 책 근거로 표시했다(5.5).
- 6.1의 헤더 비교는 표본 53개 기준이다. 전체 1,248개 비교는 D-2에서 한다.
- 2.5의 상태 기계는 문서에 명시된 전이만 담았다. 취소(IoCancelIrp), 장치 제거, 재사용(IoReuseIrp)은 아직 넣지 않았다.
- 6장의 수치는 로컬 빌드 한 번의 측정값이다. 노트가 바뀌면 다시 세야 한다.
