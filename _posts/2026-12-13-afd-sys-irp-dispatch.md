---
title: "[Windows Kernel] AFD.sys 정적 분석 (1): 요청 데이터는 IRP의 어디에 실려 오는가"
date: 2026-12-13 00:00:00 +0900
categories: [Windows Kernel, AFD]
tags: [windows-kernel, afd, irp, io-stack-location, ioctl, transfer-type, reversing]
description: "afd.sys의 DriverEntry·AfdDispatch·AfdDispatchDeviceControl을 따라가며 요청 데이터가 IRP 어디에 실려 오고, 어느 단계에서 복사되는지 정리한다."
---

> **범위와 출처**
> - 대상: `%SystemRoot%\System32\drivers\afd.sys` 10.0.26100.9949 (Windows 11 x64)
>   SHA256 `95415668C1F060C322DB2344005585DFFEE69C4F26D85D7145CBF01FB393C238`
> - 방법: IDA 디컴파일과 바이너리 정적 분석. 커널 디버거로 IRP를 잡아 본 적은 없다(`NOT_RUN`).
> - 구조체 오프셋과 전송 방식별 동작은 WDK 헤더·Microsoft Learn 기준이다.
> - IOCTL 테이블의 전달 방식 분포는 위 바이너리의 `.rdata`를 직접 떠서 확인했다(`VERIFIED`, 6절). 디스패치 코드 자체의 재구성 부분은 디컴파일 결과를 정리한 것이다.

`afd.sys`는 Winsock 소켓이 커널에서 닿는 첫 지점이다. 사용자 프로그램이 `socket`, `send`, `recv`를 호출하면 그 요청은 `ws2_32` → `mswsock`을 거쳐 `\Device\Afd`로 들어오고, AFD가 받아 TCP/IP 스택으로 내려보낸다. 이 글은 소켓 기능 자체가 아니라, **요청 하나가 AFD의 처리 함수에 닿기까지의 경로와 그 과정에서 요청 데이터가 어디에 실려 오는지**를 다룬다. 분석한 함수는 `DriverEntry`, `AfdDispatch`, `AfdDispatchDeviceControl` 셋이다.

분석에 들어가기 전에 이 글을 관통하는 한 가지 사실을 먼저 둔다. **사용자 모드에서 커널 모드로의 전환과, 사용자 메모리가 커널로 복사되는 것은 별개의 사건이다.** 시스템 콜이 일어났다고 해서 버퍼 내용이 자동으로 커널에 들어오지는 않는다. IOCTL 코드나 길이처럼 값으로 넘어오는 인자는 IRP 스택에 그대로 적히지만, 버퍼 내용이 지금 커널에 있는지 사용자 주소로만 있는지는 전송 방식에 따라 다르다. 이 글의 목표는 그 "어디에"를 세 함수에서 추적하는 것이다.

## 1. 전체 경로

```text
[유저 모드]
  socket / send / recv / WSAIoctl ...
        │  ws2_32 → mswsock → ntdll
        ▼  NtDeviceIoControlFile, NtReadFile, NtWriteFile ...
──────────────────────────────────────────────────────────────
[커널 모드]
  I/O Manager
    · 핸들 → FILE_OBJECT
    · IRP 할당, IO_STACK_LOCATION 작성
    · 전송 방식에 따라 버퍼 준비 (복사 / MDL 고정 / 그대로 전달)
        │  IoCallDriver
        ▼
  DriverObject->MajorFunction[요청 종류]
    ├─ AfdDispatch                CREATE, READ, WRITE, CLEANUP, CLOSE ...
    └─ AfdDispatchDeviceControl   IOCTL → AfdIrpCallDispatch[idx]
        │
        ▼
  IRP 완료 → (필요 시) 결과를 사용자 버퍼로 복사 → 사용자 호출 반환
```

AFD는 `FastIoDispatch`도 등록하므로 IRP를 만들지 않고 처리되는 빠른 경로가 따로 있지만, 이 글에서는 IRP를 거치는 경로만 본다.

## 2. DriverEntry — 요청을 받기 위한 준비

Windows가 `afd.sys`를 로드하면 I/O Manager가 `DRIVER_OBJECT`를 만들어 `DriverEntry(DriverObject, RegistryPath)`에 넘긴다. 초기화 코드 중 요청 처리와 직접 엮이는 지점은 셋이다.

### 장치 객체 `\Device\Afd`

```c
RtlInitUnicodeString(&DestinationString, L"\\Device\\Afd");

IoCreateDevice(DriverObject, 0, &DestinationString,
               FILE_DEVICE_NETWORK, FILE_DEVICE_SECURE_OPEN,
               FALSE, &AfdDeviceObject);
```

요청이 도착하는 주소 역할을 하는 논리 장치다. 물리 네트워크 장치와는 무관하다. 소켓을 열면 이 장치를 가리키는 파일 객체가 생기고, 그 소켓으로 오는 요청은 모두 이 장치 앞으로 온다.

### 전송 방식 플래그

```c
AfdDeviceObject->Flags |= 0x10u;   // DO_DIRECT_IO
```

`0x10`은 `DO_DIRECT_IO`다. 이 장치로 오는 READ/WRITE IRP의 버퍼를 MDL로 받겠다는 선언이며, 4절에서 다시 등장한다.

### MajorFunction 테이블

```c
memset64(DriverObject->MajorFunction, (unsigned __int64)&AfdDispatch, 0x1Cu);

DriverObject->MajorFunction[14] = AfdDispatchDeviceControl;            // IRP_MJ_DEVICE_CONTROL
DriverObject->MajorFunction[15] = AfdWskDispatchInternalDeviceControl; // IRP_MJ_INTERNAL_DEVICE_CONTROL
DriverObject->MajorFunction[23] = AfdEtwDispatch;                      // IRP_MJ_SYSTEM_CONTROL

DriverObject->FastIoDispatch = &AfdFastIoDispatch;
DriverObject->DriverUnload   = AfdUnload;
```

`MajorFunction`은 `DRIVER_OBJECT` 안의 함수 포인터 배열이다. `0x1C`(28)는 `IRP_MJ_MAXIMUM_FUNCTION + 1`, 즉 배열 전체 크기다. `memset64`는 28칸을 모두 `AfdDispatch`로 채우는 코드가 컴파일된 형태이고, 그다음 14·15·23번만 전용 함수로 덮어쓴다.

| 번호 | 요청 종류 | 연결 함수 |
|---|---|---|
| 0x00 | IRP_MJ_CREATE | AfdDispatch |
| 0x02 | IRP_MJ_CLOSE | AfdDispatch |
| 0x03 | IRP_MJ_READ | AfdDispatch |
| 0x04 | IRP_MJ_WRITE | AfdDispatch |
| 0x0E | IRP_MJ_DEVICE_CONTROL | AfdDispatchDeviceControl |
| 0x0F | IRP_MJ_INTERNAL_DEVICE_CONTROL | AfdWskDispatchInternalDeviceControl |
| 0x12 | IRP_MJ_CLEANUP | AfdDispatch |
| 0x17 | IRP_MJ_SYSTEM_CONTROL | AfdEtwDispatch |

여기서 핵심은 `DriverEntry`가 `AfdDispatch`를 호출하지 않는다는 점이다. 함수 주소를 표에 등록만 하고, 이후 요청이 오면 I/O Manager가 이 표를 보고 호출한다. 나머지 초기화(스핀락, 이벤트, 워크 아이템, 보안 설명자, 레지스트리 읽기, 버퍼 관리자, lookaside 리스트)는 요청 처리를 위한 자원 준비라 여기서는 이름만 짚고 넘어간다.

## 3. IRP와 IO_STACK_LOCATION — 요청 데이터의 위치

`DeviceIoControl(h, code, inBuf, inLen, outBuf, outLen, ...)` 호출은 커널에서 `NtDeviceIoControlFile`이 받는다. I/O Manager는 드라이버를 부르기 전에 세 가지를 해 둔다.

1. 핸들 `h`를 `FILE_OBJECT`로 변환한다. 드라이버는 핸들 값이 아니라 파일 객체 포인터를 받는다.
2. IRP를 할당하고, 이 드라이버 몫의 `IO_STACK_LOCATION`에 요청 종류(0x0E), IOCTL 코드, 입출력 길이를 적는다.
3. IOCTL 코드의 전송 방식에 맞춰 버퍼를 준비한다(4절).

IRP는 요청서 한 장이고, `IO_STACK_LOCATION`은 그 요청서에서 이 드라이버가 읽는 칸이다. 장치 스택이 여러 층이면 층마다 칸이 하나씩 붙는다. 디스패치 함수가 다룰 데이터는 결국 아래 위치에 흩어져 있으며, IDA에서 타입이 붙지 않은 오프셋 접근(`[rcx+0B8h]` 등)을 읽기 위해 x64 오프셋도 함께 적는다.

| 항목 | 필드 | x64 오프셋 |
|---|---|---|
| 현재 스택 위치 | `Irp->Tail.Overlay.CurrentStackLocation` | IRP + 0xB8 |
| 요청 종류 | `irpSp->MajorFunction` | irpSp + 0x00 |
| 출력 길이 / READ 길이 | `Parameters.DeviceIoControl.OutputBufferLength` / `Parameters.Read.Length` | irpSp + 0x08 |
| 입력 길이 | `Parameters.DeviceIoControl.InputBufferLength` | irpSp + 0x10 |
| IOCTL 코드 | `Parameters.DeviceIoControl.IoControlCode` | irpSp + 0x18 |
| 사용자 입력 주소 (NEITHER) | `Parameters.DeviceIoControl.Type3InputBuffer` | irpSp + 0x20 |
| 대상 파일 객체 | `irpSp->FileObject` | irpSp + 0x30 |
| MDL | `Irp->MdlAddress` | IRP + 0x08 |
| 시스템 버퍼 | `Irp->AssociatedIrp.SystemBuffer` | IRP + 0x18 |
| 처리 결과 | `Irp->IoStatus.Status` / `Irp->IoStatus.Information` | IRP + 0x30 / 0x38 |
| 요청자 모드 | `Irp->RequestorMode` | IRP + 0x40 |
| 사용자 출력 주소 | `Irp->UserBuffer` | IRP + 0x70 |

공개 헤더 기준 값이므로, 분석 대상 빌드에서 `dt nt!_IRP`, `dt nt!_IO_STACK_LOCATION`으로 한 번 맞춰 두는 것이 안전하다.

## 4. 버퍼 전송 방식 — 누가, 언제 복사하는가

전송 방식은 세 가지다. IOCTL은 코드 하위 2비트(METHOD_BUFFERED / METHOD_IN_DIRECT / METHOD_OUT_DIRECT / METHOD_NEITHER)로, READ/WRITE는 장치 플래그(`DO_BUFFERED_IO` / `DO_DIRECT_IO`)로 정해진다.

### METHOD_BUFFERED (0)

I/O Manager가 `max(inLen, outLen)` 크기의 커널 버퍼를 할당하고 입력을 복사한다. 드라이버는 `Irp->AssociatedIrp.SystemBuffer`만 보면 된다. 출력도 같은 버퍼에 쓰므로, 입력을 다 읽기 전에 출력을 쓰면 입력이 덮인다. 요청 완료 시 I/O Manager가 이 버퍼에서 `IoStatus.Information` 바이트만큼을 사용자 출력 버퍼로 복사한다. 따라서 드라이버가 `Information`을 실제 기록량보다 크게 적으면 초기화되지 않은 영역까지 사용자에게 넘어간다 — 커널 정보 유출의 전형적인 형태다.

### METHOD_IN_DIRECT (1), METHOD_OUT_DIRECT (2)

첫 번째 버퍼(입력)는 BUFFERED와 같게 `SystemBuffer`로 복사된다. 두 번째 버퍼는 복사하지 않는다. 대신 I/O Manager가 사용자 페이지를 메모리에 고정하고, 그 페이지를 설명하는 MDL을 `Irp->MdlAddress`에 건다. 드라이버는 `MmGetSystemAddressForMdlSafe`로 커널 주소에 매핑해 직접 접근한다. 같은 물리 페이지를 두 주소로 보는 것이라 복사가 없다. IN은 드라이버가 읽는 용도, OUT은 쓰는 용도다. `DO_DIRECT_IO`가 걸린 READ/WRITE도 이 방식으로 오며, 버퍼는 `MdlAddress`, 길이는 `Parameters.Read.Length`다.

### METHOD_NEITHER (3)

I/O Manager가 버퍼에 손대지 않고 사용자 주소를 그대로 전달한다.

- 입력: `irpSp->Parameters.DeviceIoControl.Type3InputBuffer`
- 출력: `Irp->UserBuffer`

이 주소는 요청을 보낸 프로세스 주소 공간에서만 유효하고, 커널이 검증한 적도 없다. 드라이버가 유효성과 안전한 접근을 책임진다. 아래는 일반적인 방어 패턴이며 AFD 코드가 아니다.

```c
PVOID userIn = irpSp->Parameters.DeviceIoControl.Type3InputBuffer;
ULONG inLen  = irpSp->Parameters.DeviceIoControl.InputBufferLength;
MY_INPUT local;

if (inLen < sizeof(local))
    return STATUS_INVALID_PARAMETER;

if (Irp->RequestorMode != KernelMode) {
    __try {
        ProbeForRead(userIn, sizeof(local), TYPE_ALIGNMENT(MY_INPUT));
        local = *(MY_INPUT *)userIn;   // 한 번만 읽어 커널로 복사
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
} else {
    local = *(MY_INPUT *)userIn;
}
// 이후로는 userIn을 다시 읽지 않고 local만 사용
```

길이 확인, 요청자 모드 확인, `ProbeForRead`, 예외 처리, "한 번만 읽기". 이 중 하나라도 빠지면 커널 메모리를 읽히거나, 잘못된 주소로 시스템이 죽거나, 검사 후 값이 바뀌는 double fetch가 생긴다.

### 드라이버 관점 요약

| 방식 | 입력 | 출력 | 복사 주체 |
|---|---|---|---|
| BUFFERED | `SystemBuffer` | `SystemBuffer` (같은 버퍼) | I/O Manager (입력은 진입 시, 출력은 완료 시 `Information`만큼) |
| IN/OUT_DIRECT | `SystemBuffer` | `MdlAddress`의 사용자 페이지 | 입력만 I/O Manager, 출력은 복사 없음 |
| NEITHER | `Type3InputBuffer` (사용자 주소) | `UserBuffer` (사용자 주소) | 드라이버 |

## 5. AfdDispatch — 요청 종류별 분배

```c
NTSTATUS AfdDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp);
```

IDA의 첫 줄은 다음과 같다.

```c
CurrentStackLocation = Irp->Tail.Overlay.CurrentStackLocation;
```

WDK 표현으로는 `irpSp = IoGetCurrentIrpStackLocation(Irp);` 한 줄이다. 인라인 함수라 디컴파일하면 필드 접근으로 풀린다. 포인터 하나를 읽을 뿐 복사는 없다. 이어서 `irpSp->MajorFunction`으로 분기한다.

- CREATE → `AfdCreate`
- READ → `AfdReceive`
- WRITE → `AfdSend`
- CLEANUP, CLOSE → 각 정리 함수

`AfdDispatch` 자신은 송수신도 객체 생성도 하지 않는다. 종류를 보고 담당 함수에 넘길 뿐이다.

### 핸들 → FILE_OBJECT → FsContext

분기 지점에서 다음 두 줄이 반복된다.

```c
FileObject = irpSp->FileObject;      // irpSp + 0x30
FsContext  = FileObject->FsContext;  // FILE_OBJECT + 0x18
```

세 개념의 관계는 이렇다.

```text
유저:  SOCKET s  (핸들 값)
         │  I/O Manager가 핸들 테이블에서 객체로 변환
         ▼
커널:  FILE_OBJECT           ← irpSp->FileObject
         │  FsContext (드라이버 전용 포인터)
         ▼
       AFD 내부 객체 (소켓 상태·자원)
```

핸들은 사용자 프로그램이 들고 있는 번호표이고, 드라이버에 도착할 때는 이미 `FILE_OBJECT` 포인터로 바뀌어 있다. `FsContext`는 I/O Manager가 아니라 드라이버가 채우는 칸이라, AFD가 이 소켓에 대해 들고 있는 내부 상태를 가리킨다. CREATE 시점에는 파일 객체가 막 만들어진 참이라 이 칸이 비어 있으며, 채우는 쪽은 `AfdCreate`로 보인다. 다음 글의 대상이다.

## 6. AfdDispatchDeviceControl — IOCTL별 분배

`IRP_MJ_DEVICE_CONTROL`은 `AfdDispatch`를 거치지 않고 바로 이 함수로 온다. `MajorFunction`이 "요청의 종류"였다면, IOCTL은 "그 DEVICE_CONTROL 안에서의 세부 기능"이다.

### IOCTL 코드 읽기

IDA는 이 값을 다음처럼 보여 준다.

```c
LowPart = CurrentStackLocation->Parameters.Read.ByteOffset.LowPart;
```

READ 요청이 아닌데 `Read.ByteOffset`으로 나오는 이유는 `Parameters`가 union이기 때문이다. x64에서 `Read.ByteOffset`과 `DeviceIoControl.IoControlCode`는 같은 오프셋(irpSp + 0x18)을 공유한다. Hex-Rays에서 해당 식에 커서를 두고 `Alt+Y`로 union 멤버를 `DeviceIoControl`로 고르면 원래 이름으로 복원된다.

```c
ioControlCode = irpSp->Parameters.DeviceIoControl.IoControlCode;
```

시스템 콜 인자로 넘어온 값이 스택 위치에 적혀 있는 것을 읽을 뿐, 사용자 버퍼 접근은 아니다.

### IOCTL 코드 구성

표준 `CTL_CODE` 레이아웃은 다음과 같다.

```text
 31            16 15    14 13              2 1      0
┌────────────────┬────────┬─────────────────┬────────┐
│   DeviceType   │ Access │    Function     │ Method │
└────────────────┴────────┴─────────────────┴────────┘
```

그러나 AFD 코드를 이 틀로 읽으면 `DeviceType`이 `FILE_DEVICE_NETWORK`(0x12)로 나오지 않는다. AFD는 `CTL_CODE`가 아니라 자체 매크로로 코드를 만들기 때문이다(ReactOS·libuv 헤더 기준).

```c
#define FSCTL_AFD_BASE  FILE_DEVICE_NETWORK      // 0x12
#define _AFD_CONTROL_CODE(Operation, Method) \
    ((FSCTL_AFD_BASE) << 12 | (Operation << 2) | Method)
```

16이 아니라 12만큼 민다. 그래서 예컨대 `0x12024`는 이렇게 분해된다.

```text
0x12024 = (0x12 << 12) | (9 << 2) | 0
             │             │        └─ Method 0 = METHOD_BUFFERED
             │             └─ Operation 9 = AFD_POLL
             └─ FILE_DEVICE_NETWORK
```

Method가 하위 2비트라는 점은 같아서 전송 방식 판별에는 문제가 없고, `DeviceType`·`Access`를 표준 레이아웃으로 해석할 때만 어긋난다.

### 두 테이블로 핸들러 선택

디컴파일 결과를 정리하면 분배부는 대략 이 형태다.

```c
idx = (ioControlCode >> 2) & 0x3FF;      // Operation 비트

if (idx < AFD_NUM_IOCTLS && AfdIoctlTable[idx] == ioControlCode)
    return AfdIrpCallDispatch[idx](Irp, irpSp);
// 불일치 시 에러 상태로 IRP 완료
```

같은 인덱스로 테이블 두 개를 참조하되 저장 내용이 다르다.

| 테이블 | 저장 값 | 목적 |
|---|---|---|
| `AfdIoctlTable` | IOCTL 정수값 | 요청 코드 일치 확인 |
| `AfdIrpCallDispatch` | 함수 포인터 | 처리 함수 선택 |

여기서 짚을 점은 `AfdIoctlTable`에 들어 있는 것은 핸들러 주소가 아니라 IOCTL **값**이라는 것이다. 인덱스로만 고르면 Method나 상위 비트가 다른 엉뚱한 코드가 같은 칸에 걸리므로, 원본 코드와 통째로 비교해 걸러 낸다. 이 비교가 사실상 전송 방식 검사 역할을 한다. AFD_POLL의 Method만 NEITHER로 바꾼 `0x12027`을 보내면 인덱스는 똑같이 9가 나오지만 테이블 값 `0x12024`와 달라 핸들러에 닿지 못한다. 핸들러는 "내 입력은 `SystemBuffer`에 있다"는 가정으로 짜여 있을 것이고, 이 비교가 그 가정을 지킨다.

`MajorFunction[]`과 `AfdIrpCallDispatch[]`는 둘 다 함수 포인터 배열이지만, 앞은 Windows가 정한 28가지 요청 종류의 분배표, 뒤는 AFD 내부 IOCTL의 분배표다. 요청은 두 단계에 걸쳐 분배된다.

### 관측: IOCTL 테이블의 전송 방식 분포 (`VERIFIED`)

핸들러가 사용자 버퍼를 어느 경로로 받는지는 `AfdIoctlTable`에 담긴 코드들의 Method 비트로 바로 알 수 있다. 대상 바이너리의 `.rdata`에서 `0x12xxx` 범위의 32비트 값이 연속으로 늘어선 구간을 찾으면 74개 항목의 테이블이 나오고, **항목 `k`의 코드가 모두 `(code >> 2) & 0x3FF == k`를 만족한다.** 위 분배식의 인덱스 계산과 정확히 일치하는 배치다. 각 코드의 Method 비트를 집계하면 다음과 같다.

| Method | 개수 |
|---|---|
| METHOD_NEITHER | 62 |
| METHOD_BUFFERED | 11 |
| METHOD_OUT_DIRECT | 1 |
| METHOD_IN_DIRECT | 0 |

AFD의 대다수 IOCTL이 METHOD_NEITHER다. 즉 I/O Manager는 이 요청들의 버퍼를 복사하지도, MDL로 고정하지도 않는다. **사용자 버퍼를 커널로 가져오고 검증하는 코드는 `AfdDispatchDeviceControl`이 아니라 그 아래 각 핸들러 안에 있다.** 4절에서 적은 METHOD_NEITHER 방어 패턴(길이·모드 확인, `ProbeForRead`, 한 번만 읽기)이 지켜지는지가 이 드라이버의 입력 처리 안전성을 좌우하며, 다음 분석의 1차 목표가 된다. BUFFERED로 분류된 소수 항목 중 하나가 `0x12024`(AFD_POLL)인데, 실제 Windows AFD에 직접 요청을 보내는 wepoll·libuv가 이 값을 그대로 쓴다는 점이 테이블 해석과 맞아떨어진다.

> 이 테이블은 구조(연속 배치 + 인덱스 일치)로 식별한 것이고, IDA 심벌 이름이 문자 그대로 `AfdIoctlTable`임을 교차 확인하지는 않았다. 테이블 위치는 빌드마다 다르므로 다른 버전에서는 다시 떠야 한다.

## 7. IRP 완료와 STATUS_PENDING

`AfdDispatch`와 `AfdDispatchDeviceControl` 양쪽에서 같은 마무리가 나온다.

```c
Irp->IoStatus.Status = status;
IofCompleteRequest(Irp, priorityBoost);
return status;
```

`IoCompleteRequest`는 매크로이고 실제 export 함수가 `IofCompleteRequest`라 IDA에는 이 이름으로 보인다. 데이터 관점에서 완료 단계가 중요한 이유는 4절의 BUFFERED 출력 복사가 바로 여기서 일어나기 때문이다. 드라이버가 완료를 알리면 I/O Manager가 `SystemBuffer`의 `Information` 바이트를 사용자 출력 버퍼로 옮기고 사용자 `IO_STATUS_BLOCK`에 결과를 기록한다. 위 코드에는 `Status`만 보이는데, 출력이 있는 요청이라면 `Information`은 핸들러 쪽에서 채워야 한다.

모든 요청이 즉시 끝나지는 않는다.

```c
if (status == STATUS_PENDING)
    return status;      // 완료하지 않고 반환만 한다
```

`recv`를 걸었으나 데이터가 아직 오지 않았다면 지금 완료할 수 없다. 이때는 IRP를 붙잡아 두고 `STATUS_PENDING`을 반환한 뒤, 데이터가 도착하면 그때 완료한다. **함수의 반환과 IRP의 완료는 다른 사건이다.** WDK 규칙상 `STATUS_PENDING`을 반환하기 전에 `IoMarkIrpPending`을 불러야 한다. IRP를 보류한다는 것은 그 사이 사용자 버퍼도 계속 참조한다는 뜻이고, METHOD_NEITHER의 사용자 주소는 요청 프로세스 문맥에서만 유효하므로, 완료 시점의 버퍼 처리도 이후 분석에서 함께 봐야 한다.

## 8. 데이터 흐름으로 다시 본 요약

```text
DeviceIoControl(s, code, inBuf, inLen, outBuf, outLen)
  │ NtDeviceIoControlFile
  ▼
I/O Manager
  · s → FILE_OBJECT                    (핸들은 여기서 끝)
  · IRP 할당, irpSp에 0x0E / code / inLen / outLen 기록
  · code & 3 으로 버퍼 준비
      0     BUFFERED : SystemBuffer 할당 후 inBuf 복사
      1, 2  DIRECT   : inBuf → SystemBuffer, outBuf → 페이지 고정 + MDL
      3     NEITHER  : inBuf → Type3InputBuffer, outBuf → UserBuffer (주소만)
  │ IoCallDriver
  ▼
AfdDispatchDeviceControl               (MajorFunction[0x0E])
  · irpSp에서 code 읽기
  · idx = (code>>2)&0x3FF → AfdIoctlTable[idx] == code 확인
  · AfdIrpCallDispatch[idx] 호출       ← 버퍼 내용은 여기서부터 다뤄진다
  ▼
IRP 완료 (즉시 또는 PENDING 후)
  · Status / Information 기록
  · BUFFERED면 Information만큼 SystemBuffer → outBuf
```

## 9. 근거 구분과 다음 단계

- **IDA 디컴파일로 확인**: MajorFunction 구성, `DO_DIRECT_IO` 설정, `AfdDispatch`의 종류별 분기, 두 테이블 조회, 완료·`STATUS_PENDING` 처리 형태
- **바이너리 정적 분석으로 확인(`VERIFIED`)**: IOCTL 테이블 74개 항목의 인덱스 일치와 전송 방식 분포(NEITHER 62 / BUFFERED 11 / OUT_DIRECT 1)
- **문서·공개 소스**: 구조체 오프셋, 전송 방식별 I/O Manager 동작, AFD IOCTL 매크로와 값
- **미실시(`NOT_RUN`)**: 커널 디버거로 실제 IRP 필드를 잡아 확인

다음 분석 대상은 아래와 같다.

| 대상 | 초점 | 상태 |
|---|---|---|
| `AfdCreate` | `FsContext`에 무엇을 넣는가. 소켓 생성 시 전달되는 EA 버퍼(`AfdOpenPacketXX`)를 어떻게 읽고 검증하는가 | 다음 |
| METHOD_NEITHER 핸들러 | `RequestorMode` 확인·`ProbeForRead`·커널 복사 위치, double fetch 여부 | 예정 |
| `AfdSend` / `AfdReceive` | READ/WRITE 경로의 MDL 사용, IOCTL 경로와의 차이 | 예정 |
| `AfdCleanupCore` / `AfdCloseCore` | 객체 정리 순서와 보류 IRP 처리 | 예정 |
| `AfdFastIoDispatch` | IRP를 건너뛰는 경로 | 예정 |

`IRP_MJ_CREATE`의 EA 버퍼는 `SystemBuffer`로, 길이는 `Parameters.Create.EaLength`로 드라이버에 전달된다. ReactOS의 msafd는 소켓을 열 때 `NtCreateFile`의 EA에 `AfdOpenPacketXX`라는 이름으로 소켓 정보를 싣고, wepoll은 반대로 EA 없이 `\Device\Afd`를 열면 소켓이 아닌 핸들이 된다고 적는다. 그래서 `AfdCreate`가 이 EA를 어떻게 다루는지가 다음 글의 중심이 된다.

## 참고 자료

- Microsoft Learn, [DRIVER_OBJECT](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_driver_object)
- Microsoft Learn, [IRP](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)
- Microsoft Learn, [IO_STACK_LOCATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location)
- Microsoft Learn, [Methods for Accessing Data Buffers](https://learn.microsoft.com/windows-hardware/drivers/kernel/methods-for-accessing-data-buffers)
- Microsoft Learn, [Buffer Descriptions for I/O Control Codes](https://learn.microsoft.com/windows-hardware/drivers/kernel/buffer-descriptions-for-i-o-control-codes)
- Microsoft Learn, [Defining I/O Control Codes](https://learn.microsoft.com/windows-hardware/drivers/kernel/defining-i-o-control-codes)
- Microsoft Learn, [Using Neither Buffered Nor Direct I/O](https://learn.microsoft.com/windows-hardware/drivers/kernel/using-neither-buffered-nor-direct-i-o)
- Microsoft Learn, [IoMarkIrpPending](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iomarkirppending)
- Microsoft Learn, [IRP_MJ_CREATE (IFS)](https://learn.microsoft.com/windows-hardware/drivers/ifs/irp-mj-create)
- ReactOS, [sdk/include/reactos/drivers/afd/shared.h](https://github.com/reactos/reactos/blob/master/sdk/include/reactos/drivers/afd/shared.h)
- ReactOS, [dll/win32/msafd/misc/dllmain.c](https://github.com/reactos/reactos/blob/master/dll/win32/msafd/misc/dllmain.c)
- libuv, [src/win/winsock.h](https://github.com/libuv/libuv/blob/v1.x/src/win/winsock.h)
- wepoll, [src/afd.c](https://github.com/piscisaureus/wepoll/blob/master/src/afd.c)
