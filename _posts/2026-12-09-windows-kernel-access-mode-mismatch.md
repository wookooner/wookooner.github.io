---
title: "[Windows Kernel] I/O Manager의 Access Mode Mismatch 버그 클래스 정리"
date: 2026-12-09 00:00:00 +0900
categories: [Windows Kernel, Access Mode Mismatch]
tags: [windows-kernel, io-manager, previousmode, requestormode, irp_mj_create, logic-bug, lpe, project-zero, msrc]
description: "사용자 요청이 KernelMode 요청으로 오인되는 I/O Manager의 Access Mode Mismatch 버그 클래스를 Project Zero와 MSRC 원문을 바탕으로 정리한다."
---

> **원문 출처**
> 1. James Forshaw (Google Project Zero), *Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager*, 2019-03 — <https://googleprojectzero.blogspot.com/2019/03/windows-kernel-logic-bug-class-access.html>
> 2. Steven Hunter (MSRC), *Local Privilege Escalation via the Windows I/O Manager: A Variant Finding Collaboration*, 2019-03-14 — <https://www.microsoft.com/en-us/msrc/blog/2019/03/local-privilege-escalation-via-the-windows-i-o-manager-a-variant-finding-collaboration>
>
> 1번 글은 Forshaw가 이 버그 클래스를 어떻게 발견했고 왜 생기는지를 파고들고, 2번 글은 Microsoft가 소스 전체에서 변형을 찾아낸 과정과 드라이버 개발자용 가이드를 다룬다. 두 글을 읽고 하나로 묶었으며, 직접 재현은 하지 않았다(재현 상태: `NOT_RUN`).

## 1. 핵심 요약 (TL;DR)

| 항목 | 내용 |
|---|---|
| **분석 대상** | 특정 CVE 하나가 아니라 IO Manager의 **Access Mode Mismatch**라는 버그 클래스다(Initiator/Receiver 패턴). 발견 계기가 된 **CVE-2016-3219**(MS16-074, 폰트 TOCTOU)와, 이 클래스의 Initiator로 보고된 **CVE-2018-0749**(SMBv2 서버)가 함께 얽혀 있다 |
| **핵심 위협** | 최악의 경우 **로컬 권한 상승(LPE)**. 사용자가 보낸 요청을 커널이 자기 요청(`KernelMode`)으로 착각해서 **접근 검사를 건너뛴다** |
| **영향받는 버전/환경** | 원문 분석은 Windows 10 1709 코드 기준이고, 같은 예가 1809와 Windows 7·8에도 남아 있었다. Microsoft 커널, MS 드라이버, 서드파티 드라이버 어디서든 생길 수 있다 |
| **핵심 결론** | MSRC가 찾은 후보는 Initiator 11개, Receiver 16개였지만 **그대로 LPE로 이어지는 조합은 없었다**. 그래서 수정은 심층 방어 차원으로 Windows 10 19H1에 들어갈 예정이었다. 드라이버 개발자가 챙길 일은 두 가지다. `IRP_MJ_CREATE`에서 `RequestorMode`만 믿지 말고 `SL_FORCE_ACCESS_CHECK`도 확인해야 하고, `IO_FORCE_ACCESS_CHECK`를 쓸 때는 `OBJ_FORCE_ACCESS_CHECK`도 같이 넣어야 한다 |

Windows는 요청이 어디서 왔는지를 `PreviousMode` 값 하나로 표현하는데, 이 값이 **포인터 검사(MemAC)**와 **권한 검사(SecAC)**를 한꺼번에 켜고 끈다. 스위치 하나에 전등 두 개가 물려 있는 셈이다. 그래서 커널 코드가 포인터 검사만 끄려고 스위치를 내리면 권한 검사까지 같이 꺼지고, 이 버그 클래스가 거기서 생긴다.

---

## 2. 배경 및 개요

### 2.1 발견 경위 (타임라인)

| 시점 | 사건 |
|---|---|
| 2016 | Forshaw는 P0 issue 779를 익스플로잇하던 중이었다. 폰트 파일 TOCTOU로 *사용자 지정 폰트 로딩 완화 정책*을 우회하는 버그였는데, **샌드박스 안에서 만든 심볼릭 링크가 이상하게 먹히지 않았다**. 일단 Shadow Object Directory로 돌아가 익스플로잇을 완성했고, MS는 이를 **CVE-2016-3219**(MS16-074)로 고쳤다. 이상 동작은 "나중에 볼 목록"에 적어만 두었다 |
| 1년여 뒤 | 그 이상 동작을 다시 파고들다가 `IoCreateFile`의 플래그 처리에서 **버그 클래스**를 정의했다. 가장 심각했던 SMBv2 서버 Initiator는 일반 경로로 따로 보고해서 **CVE-2018-0749**(P0 issue 1416)가 됐다 |
| 2017 BlueHat (Redmond) | MSRC 및 여러 팀과 회의를 했고, 소스 코드에 접근할 수 있는 **MSRC가 Windows 전체의 변형 탐색을 맡았다** |
| 보고 후 약 12개월 | 버그 클래스 보고에는 90일 공개 기한을 걸지 않았다. 대신 결과와 상관없이 기술 내용은 공개하기로 합의했다 |
| 2019-03 | P0 블로그와 MSRC 블로그가 함께 공개됐고, `IoCreateFile` 문서에 경고 문구가 추가됐다 |

### 2.2 꼭 알아야 할 개념

**PreviousMode (이전 접근 모드)**

모든 스레드는 `KTHREAD.PreviousMode`에 `KPROCESSOR_MODE` 값(`UserMode`/`KernelMode`)을 하나씩 들고 있고, 드라이버는 `ExGetPreviousMode()`로 이 값을 읽는다. 이름만 보면 "지금 어떤 모드로 돌고 있나"로 읽히기 쉽지만, 실제 뜻은 "이 커널 작업을 **누가 시작시켰나**"에 가깝다. 스레드가 목에 건 출입증에 발급처가 적혀 있다고 보면 된다.

```
[A] 사용자 앱이 직접 시스템 콜
 app.exe ─NtOpenFile─▶ ntdll 스텁 ─syscall─▶ nt!NtOpenFile
                                             PreviousMode = UserMode   → 검사 O

[B] 드라이버가 Zw 함수 호출
 app.exe ─NtFsControlFile─▶ driver.sys        (여기까지 PreviousMode = UserMode)
                              └─ZwOpenFile─▶  (커널이 시스템 콜 전이를 흉내)
                                              nt!NtOpenFile
                                              PreviousMode = KernelMode → 검사 X
```

`KernelMode`가 되는 경우는 두 가지다. System 프로세스에 속한 **시스템 스레드**이거나, 커널 모드 코드가 `Zw*` 함수를 불러 시스템 콜 전이를 흉내 낸 경우다. 그래서 드라이버가 사용자 요청을 처리하다가 `ZwOpenFile`을 부르면, 같은 스레드인데도 그 순간부터 PreviousMode는 KernelMode가 된다.

**PreviousMode가 켜고 끄는 두 가지 검사** (Forshaw의 용어)

| | SecAC (Security Access Checking) | MemAC (Memory Access Checking) |
|---|---|---|
| 목적 | 호출자에게 그 자원에 접근할 **권한**이 있나 | 호출자가 넘긴 **포인터**가 사용자 영역인가 |
| 대표 API | `SeAccessCheck`, `SePrivilegeCheck` (Security Reference Monitor) | `ProbeForRead`/`ProbeForWrite`, `MmUserProbeAddress`와 비교 |
| `KernelMode`일 때 | **자동 통과** | 검사 생략 (커널 포인터 허용) |
| 잘못되면 | 권한 없는 자원 접근 → LPE | 커널 메모리 읽기/쓰기 → LPE |

곤란한 건 이 값이 스레드에 **하나**뿐이라 SecAC와 MemAC를 **따로 끌 수 없다**는 점이다. MemAC만 끄려다 SecAC까지 꺼지기도 하고, 그 반대 상황도 생긴다. 원래 NT 설계가 이렇게 생겼고, 호환성 때문에 앞으로 바뀔 가능성도 낮다.

**IO Manager의 파일 열기 API 두 갈래**

| API | 누가 부르나 | AccessMode 결정 |
|---|---|---|
| `NtCreateFile`/`NtOpenFile` (`Zw*`) | 주로 사용자 모드 (커널도 가능) | 스레드의 PreviousMode |
| `IoCreateFile`/`IoCreateFileEx` (+ `FltCreateFile*`) | **커널 모드 전용** (시스템 콜 전이 없음) | 스레드의 PreviousMode + **Options 플래그** |

어느 쪽으로 들어오든 결국 내부 함수 **`IopCreateFile`**로 모인다.

**세 개의 "강제 검사" 플래그**

이 버그 클래스를 이해하려면 아래 세 플래그가 각각 어디에 실리고 무엇을 바꾸는지부터 구분해 둬야 한다.

| 약어 | 이름 | 넣는 곳 | 효과 |
|---|---|---|---|
| **INPC** | `IO_NO_PARAMETER_CHECKING` | `IoCreateFile`의 `Options` | 매개변수(포인터) 검사를 건너뛰라는 플래그인데, 실제로는 **AccessMode 자체를 `KernelMode`로** 바꿔서 SecAC까지 꺼진다 |
| **IFAC** | `IO_FORCE_ACCESS_CHECK` | `IoCreateFile`의 `Options` | "파일 보안 설명자로 접근 검사하라"는 뜻이다. 하지만 IRP 스택에 **`SL_FORCE_ACCESS_CHECK`(SFAC)** 를 켜 줄 뿐 `RequestorMode`는 그대로 둔다 |
| **OFAC** | `OBJ_FORCE_ACCESS_CHECK` | `OBJECT_ATTRIBUTES.Attributes` | Object Manager가 이름을 조회하는 단계에서 AccessMode를 **`UserMode`로 되돌린다**. INPC보다 우선한다 |

MSRC 글은 여기에 두 가지를 보탠다. `IoCreateFileEx`와 `FltCreateFile*` 계열은 **항상 INPC를 넣은 채로 동작하는데**, P0 글은 이걸 문서에 없는 동작이라고 지적했다. 그리고 OFAC는 원래 XP 시절 레지스트리 호출용으로 들어간 플래그였다.

---

## 3. 심층 기술 분석

### 3.1 분석 환경

| 구분 | 내용 |
|---|---|
| P0 (원문 1) | Windows 10 1709에 들어 있는 바이너리를 봤다. 커널 디버거로 `RtlIsSandboxedToken`에 중단점을 걸어 `AccessMode`를 확인했고, 특별한 정적 분석 도구 없이 **수동 리버싱**으로 찾았다. 직접 만든 Initiator로 WS2IFSL을 설정해 버그체크까지 재현했다 |
| MSRC (원문 2) | Windows 소스에 **Semmle QL**(현 CodeQL)로 패턴을 질의하고, 플래그 조합을 추적하는 자체 데이터 흐름 분석을 붙였다. 기본 탑재 서드파티 드라이버는 import 테이블로 걸러 **IDA Pro**로 확인했다 |
| 이 글 | 원문 정독 요약이다. 직접 디버깅·재현은 하지 않았다 (`NOT_RUN`) |

### 3.2 근본 원인 ①: 샌드박스에서 만든 심볼릭 링크가 막힌 이유

폰트 파일을 여는 win32k 코드를 요지만 추리면 다음과 같다.

```c
InitializeObjectAttributes(&oa, &path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, ...); // OFAC 없음
IoCreateFile(&h, GENERIC_READ, &oa, ..., IO_NO_PARAMETER_CHECKING | IO_FORCE_ACCESS_CHECK);
```

경로 중간에 샌드박스에서 만든 Object Manager 심볼릭 링크가 끼어 있으면 이 호출은 `STATUS_OBJECT_NAME_NOT_FOUND`로 실패했다. 원인을 따라가면 Windows 10에 들어간 **심볼릭 링크 완화**와 만나게 된다. 샌드박스 안에서 만든 링크에는 `SANDBOX_FLAG`가 붙고, 나중에 `ObpParseSymbolicLink`가 그 링크를 파싱할 때 호출자가 샌드박스가 아니면 링크를 따라가지 않는다. 덜 신뢰된 쪽이 깔아 둔 링크로 특권 프로세스를 엉뚱한 파일로 끌고 가지 못하게 하려는 장치다.

호출자가 샌드박스인지는 `RtlIsSandboxedToken(SubjectContext, AccessMode)`이 판단한다. `AccessMode == KernelMode`면 볼 것도 없이 **바로 FALSE**(샌드박스 아님, 즉 특권 호출자)를 돌려준다. 그렇지 않을 때만 Medium DACL 보안 설명자에 `READ_CONTROL`로 `SeAccessCheck`를 걸어 보고, 통과하면 역시 FALSE를 돌려준다.

그런데 디버거로 확인해 보니 샌드박스 프로세스의 스레드에서 온 호출인데도 `AccessMode`가 **KernelMode**였다. 커널은 이 요청을 특권 호출자의 것으로 판단했고, 완화 규칙대로 링크를 거부했다. 그렇다면 이 KernelMode는 어디서 왔을까. 답은 `IopCreateFile`이 플래그를 다루는 방식에서 나온다.

### 3.3 근본 원인 ②: `IopCreateFile`이 INPC를 처리하는 방식

```c
// IopCreateFile 요지 (원문의 단순화 코드를 다시 요약)
AccessMode = (Options & IO_NO_PARAMETER_CHECKING) ? KernelMode
                                                  : CurrentThread->PreviousMode;
ParseContext.Options = Options;          // IFAC는 확인하지 않고 그대로 전달만 함
return ObOpenObjectByName(ObjectAttributes, IoFileObjectType, AccessMode,
                          ..., &ParseContext, &Handle);
```

INPC를 넣는 이유는 MemAC를 꺼서 커널 버퍼 포인터를 넘기기 위해서다. 그런데 `IopCreateFile`은 포인터 검사를 Object Manager에 맡기는 구조라 MemAC만 골라서 끌 방법이 없다. 그래서 **AccessMode를 통째로 `KernelMode`로** 바꿔 버리고, 그 순간 SecAC도 함께 꺼진다. 이때 스레드의 `PreviousMode` 자체는 건드리지 않고 **아래로 넘기는 AccessMode 값만** 바꾼다는 점도 눈여겨볼 만하다.

IFAC는 이 단계에서 아무 효과가 없다. `ParseContext`에 실려 IO Manager 쪽으로 넘어갈 뿐이기 때문이다. 반면 OFAC는 `ObOpenObjectByName` 안쪽의 `ObpLookupObjectName`이 직접 확인하고, 켜져 있으면 AccessMode를 `UserMode`로 되돌린다. 폰트를 열 때 OFAC까지 줬다면 심볼릭 링크 파싱도 UserMode로 진행됐을 테니 폰트 익스플로잇도 문제없이 동작했다는 얘기가 된다.

결국 OFAC가 없는 한, **Object Manager 파싱 도중 AccessMode를 믿는 동작은 전부 보안 검사가 꺼진 채로 도는** 셈이다. 흥미로운 결과지만 Forshaw가 말하려는 본 버그는 아니다. 진짜 문제는 그다음, IO Manager가 드라이버에 요청을 넘기는 단계에서 생긴다.

### 3.4 근본 원인 ③: IRP까지 내려가면 무슨 일이 생기나

```
IoCreateFile(Options = INPC | IFAC, ObjAttr에 OFAC 없음)
 └─ IopCreateFile                 AccessMode = KernelMode, ParseContext.Options = INPC|IFAC
     └─ ObOpenObjectByName(KernelMode)
         └─ ObpLookupObjectName   (OFAC 있으면 여기서 UserMode로 복귀 — 지금은 없음)
             ├─ ObpParseSymbolicLink(KernelMode) → RtlIsSandboxedToken = FALSE   ← 3.2의 현상
             └─ IopParseDevice(KernelMode, ParseContext)   (Device 타입의 파스 루틴)
                 ├─ 장치 traverse 검사 등
                 └─ IRP 생성
                     ├─ Irp->RequestorMode = KernelMode           ← AccessMode 그대로
                     └─ IrpSp->Flags |= SL_FORCE_ACCESS_CHECK     ← IFAC일 때만 (SFAC)
                         └─ 드라이버의 IRP_MJ_CREATE 핸들러 (= Receiver)
                              ✔ NTFS : SFAC가 있으면 UserMode로 취급해 SecAC 수행
                              ✘ 취약 : RequestorMode만 보고 "커널 요청"으로 신뢰
```

IRP에 `RequestorMode`가 따로 있는 건 IRP가 **비동기로** 다른 스레드에서 처리될 수 있기 때문이다. 요청을 처리하는 스레드가 요청을 시작한 스레드라는 보장이 없으니 스레드의 PreviousMode는 믿을 수 없다. 그래서 IRP는 택배 송장처럼 보낸 사람(`RequestorMode`)을 따로 적어서 들고 다닌다.

문제는 IFAC를 줘도 이 `RequestorMode`가 UserMode로 **바뀌지 않는다**는 데서 시작한다. INPC로 열었다면 드라이버가 받는 값은 여전히 `KernelMode`이고, 대신 `IO_STACK_LOCATION.Flags`에 `SL_FORCE_ACCESS_CHECK`가 켜질 뿐이다. 송장의 보낸 사람 칸은 "커널"로 둔 채 "본인 확인 필요" 스티커만 하나 붙여 보내는 구조다. 이 스티커를 확인하는 일은 전적으로 **받는 드라이버의 책임**이다.

NTFS는 이 규칙을 알고 있어서 "실효 모드"를 따로 계산한다. `IRP_MJ_CREATE`이면서 SFAC가 켜져 있으면 `UserMode`로, 아니면 `Irp->RequestorMode`로 보고, 보안과 관련된 판단은 전부 이 값을 기준으로 내린다. 그런데 Windows에서는 **장치를 여는 드라이버라면 파일 시스템을 구현하지 않더라도 사실상 파일 시스템 드라이버처럼 `IRP_MJ_CREATE`를 받는다**. 이런 드라이버는 대부분 이 규칙을 모르고, Receiver 버그는 바로 여기서 나온다.

### 3.5 버그 클래스의 정의: Initiator + Receiver

LPE까지 가려면 아래 **두 부품이 모두** 있어야 한다.

| 부품 | 조건 |
|---|---|
| **Initiator** (커널 쪽 요청자) | `IoCreateFile`/`IoCreateFileEx`(또는 `FltCreateFile*`)를 부르면서 INPC(+IFAC)는 주고 **OFAC는 주지 않는** 코드다. 공격자가 **경로(객체 이름)를 조종**할 수 있어야 쓸모가 있고, 커널 자신일 수도 드라이버일 수도 있다 |
| **Receiver** (취약한 수신자) | `IRP_MJ_CREATE`를 처리하면서 `RequestorMode`로 **보안 결정을 내리고**, SFAC는 확인하지 않는 드라이버다 |

원문 1의 표를 옮기면, 스레드 PreviousMode가 UserMode일 때 플래그 조합별 결과는 다음과 같다.

| 호출 | INPC | IFAC | OFAC | IRP RequestorMode | SFAC | Initiator 가능? |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| IoCreateFile | – | – | – | User | – | 아니오 |
| IoCreateFile | O | – | – | **Kernel** | – | **예** |
| IoCreateFile | O | O | – | **Kernel** | O | **예** |
| IoCreateFile | 무관 | 무관 | O | User | 무관 | 아니오 |
| IoCreateFileEx | – | – | – | **Kernel** | – | **예** (항상 INPC) |
| IoCreateFileEx | O | – | – | **Kernel** | – | **예** |
| IoCreateFileEx | O | O | – | **Kernel** | O | **예** |
| IoCreateFileEx | 무관 | 무관 | O | User | 무관 | 아니오 |

표에서 보듯 **OFAC가 있으면 이 표가 다루는 Access Mode Mismatch의 Initiator 조건에서는 벗어난다**. 다른 취약점 가능성까지 모두 없어진다는 뜻은 아니다. 반대로 IFAC조차 없는 호출은 SFAC가 생기지 않으니 **NTFS도 검사를 하지 않는다**. 공격자가 경로나 인자를 조종할 수 있다면 별도의 "특권 파일 접근" 취약점으로 이어질 수 있다는 뜻이다.

가장 이상적인 Initiator는 사용자가 준 **임의 경로**를 모든 인자를 조종할 수 있게 열어 주고, 그 핸들을 사용자에게 돌려주는 코드다. 다만 Receiver에 따라서는 그 정도 통제가 없어도 된다. Receiver 쪽에서 벌어질 수 있는 일도 여러 가지인데, 남은 파일 이름을 파싱해 다른 파일을 열 수도 있고, **확장 속성(EA)** 블록을 해석해 동작을 바꿀 수도 있다. 원래는 접근 검사가 필요한 장치 열기가 KernelMode라는 이유만으로 통과되는 경우도 있다.

### 3.6 실제 사례 (Windows 10 1709 기준, 모두 Microsoft 코드)

Receiver는 찾아볼 import 함수가 딱 정해져 있지 않아서 Initiator보다 찾기 어렵다. Forshaw는 `IoCreateDevice`를 import하는(=장치를 노출하는) 드라이버 중에서 `SeAccessCheck`, `ObReferenceObjectByHandle`처럼 `AccessMode`를 인자로 받는 API를 쓰는 것만 추린 뒤 수동으로 분석했다. 그 과정에서 NTFS·FAT 같은 "진짜" 파일 시스템 드라이버는 늘 올바르게 처리하고 있었다.

| Receiver | 문제 | 영향 |
|---|---|---|
| **WS2IFSL** | 파일을 만들 때 EA(`NifsSct`=소켓, `NifsPvd`=프로세스 파일)를 읽고, `Irp->RequestorMode`를 그대로 APC 설정에 쓴다 | KernelMode로 열면 콜백 **APC가 커널 모드로 실행**된다. 다만 최신 Win10에선 APC 루틴을 사용자 주소로 두면 **SMEP**/kCFG 때문에 버그체크가 난다 |
| **NPFS** (named pipe) | SFAC는 확인하지만, `RequestorMode == KernelMode`일 때만 임의 EA를 받아 준다 | 클라이언트 **PID·세션 ID·컴퓨터 이름을 위조**할 수 있다(`GetNamedPipeClientProcessId` 등으로 노출되는 값). 원래는 SMB 드라이버를 위한 기능이다 |

Initiator는 `IoCreateFile` 계열을 import한 곳을 찾아 `Options`와 객체 속성 플래그만 보면 되므로 상대적으로 수월하다.

| Initiator | 경로 | 특징 |
|---|---|---|
| **`NtSetInformationFile`** (`FileRenameInformation`) | `IopOpenLinkOrRenameTarget` → `IoCreateFileEx`(INPC + 보통 IFAC, `IO_OPEN_TARGET_DIRECTORY`) | 이름 바꾸기 대상 경로를 사용자가 정한다. 조종할 수 있는 건 **전체 경로뿐**이다 |
| **SMBv2 서버** (`Smb2CreateFile`) | 시스템 스레드에서 `IoCreateFileEx`(IFAC + `IO_STOP_ON_SYMLINK`. 이미 KernelMode라 INPC는 필요 없음) | 아래 3.7에서 설명. **원문에서 찾은 가장 강력한 Initiator**로, CVE-2018-0749가 됐다 |

### 3.7 SMBv2 Initiator 동작 메커니즘

1. SMB 서버는 공유 볼륨 핸들을 기준으로 한 **상대 경로**로 파일을 연다. 그래서 정상적으로는 임의의 Object Manager 경로로 빠져나갈 수 없다.
2. 로컬 디렉터리에 **마운트 포인트(리파스 포인트)**를 걸어 두고 자기 SMB 서버에 접속하는 방법이 있긴 하다. 하지만 커널이 마운트 포인트 대상을 디스크·CD-ROM·테이프 장치로 제한해 둔다.
3. SMB는 NTFS 심볼릭 링크 정보를 클라이언트에 돌려줘야 해서 `IO_STOP_ON_SYMLINK`로 파일을 연다. 그러면 리파스를 만났을 때 `STATUS_STOPPED_ON_SYMLINK`와 함께 `REPARSE_DATA_BUFFER`를 받는다.
4. 버퍼가 마운트 포인트면 `SrvGraftName`이 그 문자열만 가지고 **새 절대 경로**를 만들어 다시 연다. 이때 **대상 장치 종류를 다시 검사하지 않기 때문에** 2번의 장치 제한이 풀리고, 시스템의 **임의 장치**를 열 수 있게 된다.
5. 게다가 시스템 스레드라서 `RequestorMode`와 PreviousMode가 모두 KernelMode이고, **EA 버퍼를 포함한 거의 모든 인자**를 조종할 수 있다.

물론 한계도 있었다. 열린 장치가 파일 정보 조회 같은 일부 IRP를 지원하지 않으면 서버가 핸들을 돌려주지 않고, 서버가 보낼 수 있는 IOCTL도 일부러 제한되어 있다. MS는 특수한 **ECP(Extra Create Parameter)**를 붙여 심볼릭 링크를 뺀 나머지 리파스 포인트를 걸러내는 식으로 이 문제를 고쳤다.

---

## 4. 개념 증명 (PoC) / 시나리오 재현

원문에도 완성된 익스플로잇은 없다. Forshaw도 **바로 LPE로 이어지는 Initiator/Receiver 쌍은 찾지 못했다**고 밝혔기 때문이다. 아래에는 원문이 제시한 조합을 단계별로 옮겼고, 악용에 쓰일 수 있는 세부 사항은 뺐다.

### 4.1 원문이 제시한 공격 시나리오 (개념)

```
[가장 좋은 조합] SMBv2 Initiator + NPFS Receiver
 1. 로컬 디렉터리에 마운트 포인트 설정 (대상: \Device\NamedPipe\...)        ── (세부 생략)
 2. 로컬 SMB 공유로 그 경로를 열고 EA = ClientProcessId/SessionId 조작   ── (세부 생략)
 3. SMB 서버(시스템 스레드, KernelMode)가 SrvGraftName → 장치 검사 없이 재오픈
 4. NPFS: RequestorMode == KernelMode → 임의 EA 허용 → 클라이언트 PID/세션 위조
 5. 클라이언트 PID를 보안 판단에 쓰는 서비스가 있다면 → 권한 상승
    (Forshaw는 그런 서비스를 찾지 못함. 서드파티 서비스엔 있을 수 있음)

[WS2IFSL 경로]
 - SMB 서버가 Read/Write 가능한 핸들만 돌려줬다면 → 커널 모드 APC 실행까지 이어졌을 것
 - 직접 만든 Initiator로 실험한 결과: APC 루틴이 사용자 주소면 SMEP로 버그체크
```

### 4.2 결과 (원문 관측값)

WS2IFSL은 Forshaw가 직접 만든 Initiator로 설정해 봤고, **커널 모드 APC가 실행되는 시점에 버그체크**가 났다(원문에 스크린샷이 있다). MSRC가 Windows 소스 전체를 훑은 결과는 Initiator 후보 **11개**, Receiver 후보 **16개**였지만, **지원 중인 Windows에서 바로 LPE가 되는 조합은 나오지 않았다**.

### 4.3 내 실습 환경에서 확인하려면 (계획, `NOT_RUN`)

호스트에서는 드라이버를 로드하지 않기로 했으니, 확인은 Hyper-V 게스트에서 직접 만든 테스트 드라이버로만 한다.

Receiver 역할을 할 테스트 드라이버는 `IRP_MJ_CREATE`에서 두 값만 로그로 남기면 충분하다.

```c
NTSTATUS DispatchCreate(PDEVICE_OBJECT Dev, PIRP Irp) {
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    DbgPrint("RequestorMode=%d SFAC=%d\n",
             Irp->RequestorMode, !!(sp->Flags & SL_FORCE_ACCESS_CHECK));
    /* ... 완료 처리 ... */
}
```

Initiator 역할 드라이버는 사용자 요청(PreviousMode = UserMode)을 처리하는 도중에 이 테스트 장치를 `IoCreateFile`로 열되, `INPC`/`IFAC`/`OFAC` 조합을 바꿔 가며 연다. 로그가 3.5의 조합표와 일치하면 된다. 특히 INPC만 줬을 때 `RequestorMode=0(Kernel), SFAC=0`이 찍히는지, OFAC를 더했을 때 `RequestorMode=1(User)`로 바뀌는지를 확인할 생각이다.

---

## 5. 탐지 및 대응 방안

### 5.1 공식 패치 / 수정 내역

| 대상 | 조치 |
|---|---|
| CVE-2016-3219 (MS16-074) | 이 클래스를 발견한 계기였던 폰트 TOCTOU를 수정 |
| CVE-2018-0749 (SMBv2 서버) | ECP로 심볼릭 링크 외 리파스 포인트를 차단해, 마운트 포인트를 거쳐 임의 장치를 여는 경로를 막음 |
| MSRC 변형 조사 결과 | Initiator 11개, Receiver 16개 후보에 대해 **심층 방어 수정을 Windows 10 19H1에** 반영할 예정이었다. 일부는 호환성 테스트가 필요하거나 기본 비활성 상태의 폐기 예정 구성요소라서 보류했다. MSRC 글에 개별 CVE 번호는 없다 |
| 검토했지만 채택하지 않은 방안 | "IFAC가 있으면 RequestorMode를 자동으로 UserMode로" 같은 API 차원의 일괄 변경은 **서드파티 드라이버 호환성 위험** 때문에 접었다 |
| 문서 | `IoCreateFile` 문서에 "사용자 모드에서 시작된 요청에 INPC와 IFAC를 함께 쓴다면 OFAC도 설정하라"는 경고가 추가됐다 ([docs 커밋](https://github.com/MicrosoftDocs/windows-driver-docs-ddi/commit/27fbdc7f2165d2920636cd78262877075abf6d77)) |

드라이버 코드에서 실제로 고칠 부분은 MSRC 권고를 요약하면 아래 두 곳이다. Receiver는 `IRP_MJ_CREATE` 핸들러에서 SFAC를 함께 본다.

```diff
 NTSTATUS DispatchCreate(PDEVICE_OBJECT Dev, PIRP Irp) {
+    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
-    if (Irp->RequestorMode != KernelMode)
+    if (Irp->RequestorMode != KernelMode ||
+        (sp->Flags & SL_FORCE_ACCESS_CHECK))
         return STATUS_ACCESS_DENIED;   // 사용자 요청으로 취급
     ...
```

Initiator는 사용자 요청을 대신해 파일을 열 때 OFAC를 명시한다.

```diff
 InitializeObjectAttributes(&oa, &name,
-                           OBJ_CASE_INSENSITIVE,
+                           OBJ_CASE_INSENSITIVE | OBJ_FORCE_ACCESS_CHECK,
                            NULL, NULL);
 IoCreateFileEx(&h, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, ..., FILE_OPEN, ...,
                CreateFileTypeNone, NULL, IO_FORCE_ACCESS_CHECK, NULL);
```

### 5.2 임시 완화 / 개발 체크리스트 (Workaround)

이 클래스는 네트워크 설정이나 방화벽 정책으로 막을 수 있는 종류가 아니어서, 결국 코드 리뷰 기준이 완화책 역할을 한다.

- [ ] `IRP_MJ_CREATE`(또는 미니필터 pre-create)에서 `Irp->RequestorMode`로 보안 결정을 내리고 있다면 **SFAC도 같이 확인**하거나, NTFS처럼 "실효 모드"를 계산하는 함수를 따로 둔다.
- [ ] 사용자 요청을 처리하는 도중 `IoCreateFile*`/`FltCreateFile*`/`ZwCreateFile`을 부른다면 **`OBJ_FORCE_ACCESS_CHECK`를 명시**한다. 이전 모드가 IRP의 요청자 모드로 그대로 이어진다고 가정하면 안 된다.
- [ ] `IoCreateFileEx`/`FltCreateFile*`는 **항상 INPC가 켜진 것처럼 동작한다**는 점을 잊지 않는다.
- [ ] 파스 루틴이나 심볼릭 링크 처리처럼 Object Manager 파싱 중에 `AccessMode`를 믿는 코드도 같은 문제를 안고 있는지 본다.
- [ ] 장치 자체의 접근 권한은 `IoCreateDeviceSecure`로 SDDL 기반 보안 설명자를 적용한다. 장치 네임스페이스의 trailing-name open에도 같은 보안 검사가 필요하면 `FILE_DEVICE_SECURE_OPEN` 특성을 함께 검토한다.

### 5.3 탐지 룰 및 IoC

악성코드나 공격 캠페인이 아니라 버그 클래스라서 해시·C2 IP·도메인 같은 **IoC는 해당 사항이 없다**. 로컬 커널 로직 문제라 네트워크 시그니처나 이벤트 로그 패턴으로 잡기도 어려워서 **Sigma/Snort 룰도 해당 없음**으로 둔다. SMBv2 사례조차 로컬 루프백 접속을 이용했다. 대신 원문 1·2에서 쓴 선별 기준을 옮겨서 **감사(audit) 대상을 고르는 용도**로 쓸 수는 있다.

**YARA: 드라이버 감사 대상 선별용** (악성 탐지 룰이 아니고 오탐이 많다. 문법도 아직 검증하지 못했다 `NOT_RUN`)

```yara
import "pe"

rule Audit_AccessMode_Initiator_Candidate
{
    meta:
        description = "IoCreateFile 계열을 import하는 커널 드라이버 → Initiator 후보 (수동 검토 필요)"
        reference   = "Project Zero 2019-03, MSRC 2019-03-14"
    condition:
        pe.is_pe and pe.subsystem == pe.SUBSYSTEM_NATIVE and
        ( pe.imports("ntoskrnl.exe", "IoCreateFile")   or
          pe.imports("ntoskrnl.exe", "IoCreateFileEx") or
          pe.imports("FLTMGR.SYS",   "FltCreateFile")  or
          pe.imports("FLTMGR.SYS",   "FltCreateFileEx") or
          pe.imports("FLTMGR.SYS",   "FltCreateFileEx2") )
}

rule Audit_AccessMode_Receiver_Candidate
{
    meta:
        description = "장치/필터를 노출하고 AccessMode를 받는 API를 쓰는 드라이버 → Receiver 후보"
    condition:
        pe.is_pe and pe.subsystem == pe.SUBSYSTEM_NATIVE and
        ( pe.imports("ntoskrnl.exe", "IoCreateDevice") or
          pe.imports("FLTMGR.SYS",   "FltRegisterFilter") ) and
        ( pe.imports("ntoskrnl.exe", "SeAccessCheck") or
          pe.imports("ntoskrnl.exe", "ObReferenceObjectByHandle") )
}
```

**소스 감사 기준** (MSRC가 Semmle QL로 찾은 패턴)

Initiator 쪽은 `IO_FORCE_ACCESS_CHECK`와 `IO_NO_PARAMETER_CHECKING`이 켜져 있는데 `OBJ_FORCE_ACCESS_CHECK`는 없는 채로 `IopCreateFile`에 도달하는 경로를 찾고, 그중 **공격자가 객체 이름을 조종할 수 있는 것**만 남긴다. Receiver 쪽은 `IRP_MJ_CREATE` 디스패치/필터 함수에서 도달할 수 있으면서 `Irp->RequestorMode`의 영향을 받는 분기를 찾되, `SL_FORCE_ACCESS_CHECK`/`Flags`를 함께 검사하는 경우는 뺀다.

더 넓게 훑을 때는 모든 `ZwCreateFile`/`ZwOpenFile` 호출 중 OFAC가 없고, **EaBuffer가 NULL이 아니거나 `OBJ_KERNEL_HANDLE`이 없는** 호출을 본다. MSRC가 이렇게 돌렸을 때 결과는 수백 건이었지만 실제로 쓸 만한 Initiator는 없었다.

**WinDbg로 Receiver 동작 확인 (게스트 VM)**

```
bp <driver>!DispatchCreate                      ; x64: rcx=DeviceObject, rdx=Irp
dt nt!_IRP @rdx RequestorMode
dt nt!_IRP @rdx Tail.Overlay.CurrentStackLocation
dt nt!_IO_STACK_LOCATION <위 주소> MajorFunction Flags   ; Flags에 SL_FORCE_ACCESS_CHECK?
```

---

## 6. 참고 자료

- [원문 1] James Forshaw, *Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager*, Project Zero, 2019-03 — <https://googleprojectzero.blogspot.com/2019/03/windows-kernel-logic-bug-class-access.html>
- [원문 2] Steven Hunter, *Local Privilege Escalation via the Windows I/O Manager: A Variant Finding Collaboration*, MSRC, 2019-03-14 — <https://www.microsoft.com/en-us/msrc/blog/2019/03/local-privilege-escalation-via-the-windows-i-o-manager-a-variant-finding-collaboration>
- P0 issue 779 (폰트 TOCTOU) — <https://bugs.chromium.org/p/project-zero/issues/detail?id=779>
- P0 issue 1416 / CVE-2018-0749 (SMBv2 서버) — <https://bugs.chromium.org/p/project-zero/issues/detail?id=1416>
- MS16-074 (CVE-2016-3219) — <https://docs.microsoft.com/en-us/security-updates/SecurityBulletins/2016/ms16-074>
- Windows 10 심볼릭 링크 완화 (P0, 2015) — <https://googleprojectzero.blogspot.com/2015/08/windows-10hh-symbolic-link-mitigations.html>
- `IoCreateFile` 문서 — <https://docs.microsoft.com/en-us/windows-hardware/drivers/ddi/content/wdm/nf-wdm-iocreatefile>
- `IoCreateFileEx` 문서 — <https://docs.microsoft.com/en-us/windows-hardware/drivers/ddi/content/ntddk/nf-ntddk-iocreatefileex>
- PreviousMode 문서 — <https://docs.microsoft.com/en-us/windows-hardware/drivers/kernel/previousmode>
- `IRP_MJ_CREATE` (IFS) — <https://docs.microsoft.com/en-us/windows-hardware/drivers/ifs/irp-mj-create>
- ECP 사용법 — <https://docs.microsoft.com/en-us/windows-hardware/drivers/ifs/using-extra-create-parameters-with-an-irp-mj-create-operation>
- `IoCreateFile` 문서 경고 추가 커밋 — <https://github.com/MicrosoftDocs/windows-driver-docs-ddi/commit/27fbdc7f2165d2920636cd78262877075abf6d77>
