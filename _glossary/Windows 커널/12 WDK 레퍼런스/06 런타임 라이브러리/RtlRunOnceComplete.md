---
title: "RtlRunOnceComplete"
ko: "일회성 초기화 완료"
kind: function
summary: "RtlRunOnceComplete 루틴은 RtlRunOnceBeginInitialize가 시작한 일회성 초기화를 완료한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrunoncecomplete"
---

## 공식 설명

> The RtlRunOnceComplete routine completes the one-time initialization began by RtlRunOnceBeginInitialize.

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
| `Flags` | in | Drivers can optionally specify one or more of the following flags: #### RTL_RUN_ONCE_ASYNC Operate in asynchronous mode. |  |
| `Context` | in, optional | Specifies the initialized data. |  |

## 반환값

RtlRunOnceComplete returns one of the following NTSTATUS values: Return code Description STATUS_SUCCESS The operation completed successfully.

## 출처

- Microsoft Learn: [RtlRunOnceComplete](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrunoncecomplete)
