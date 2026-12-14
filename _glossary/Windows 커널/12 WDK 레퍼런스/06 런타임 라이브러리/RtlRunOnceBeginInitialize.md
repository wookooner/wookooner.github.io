---
title: "RtlRunOnceBeginInitialize"
ko: "일회성 초기화 시작"
kind: function
summary: "RtlRunOnceBeginInitialize 루틴은 일회성 초기화를 시작한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrunoncebegininitialize"
---

## 공식 설명

> The RtlRunOnceBeginInitialize routine begins a one-time initialization.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RunOnce` | in, out | Pointer to the RTL_RUN_ONCE one-time initialization structure. |  |
| `Flags` | in | Drivers can optionally specify one or more of the following flags: #### RTL_RUN_ONCE_ASYNC Perform initialization asynchronously. |  |
| `Context` | out | Specifies a pointer to a PVOID variable that receives the initialized data. |  |

## 반환값

RtlRunOnceBeginInitialize returns one of the following NTSTATUS values: Return code Description STATUS_SUCCESS The one-time initialization has already completed.

## 출처

- Microsoft Learn: [RtlRunOnceBeginInitialize](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrunoncebegininitialize)
