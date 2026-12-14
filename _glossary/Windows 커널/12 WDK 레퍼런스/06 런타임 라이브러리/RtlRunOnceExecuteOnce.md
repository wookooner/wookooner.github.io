---
title: "RtlRunOnceExecuteOnce"
ko: "일회성 초기화 수행"
kind: function
summary: "RtlRunOnceExecuteOnce는 일회성 초기화를 수행한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrunonceexecuteonce"
---

## 공식 설명

> The RtlRunOnceExecuteOnce performs a one-time initialization.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL (See Remarks section.) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows Vista. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RunOnce` | in, out | A pointer to the RTL_RUN_ONCE one-time initialization structure. |  |
| `InitFn` | in | A pointer to a RunOnceInitialization routine. |  |
| `Parameter` | in, out | The value to pass as the Parameter parameter to the RunOnceInitialization routine. |  |
| `Context` | out | A pointer to a PVOID variable that receives the initialized data. |  |

## 반환값

RtlRunOnceExecuteOnce returns STATUS_SUCCESS if the operation succeeds, or the appropriate NTSTATUS error code if the operation fails.

## 출처

- Microsoft Learn: [RtlRunOnceExecuteOnce](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlrunonceexecuteonce)
