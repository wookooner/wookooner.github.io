---
title: "RTL_RUN_ONCE_INIT_FN"
ko: "일회성 초기화 루틴"
kind: function
summary: "RunOnceInitialization 루틴은 일회성 초기화 작업을 수행한다."
defined_in: "각 드라이버가 구현 (프로토타입: ntddk.h)"
decl: driver_impl
module: "[[Run-Time Library]]"
related: ["[[RtlRunOnceBeginInitialize]]", "[[RtlRunOnceComplete]]", "[[RtlRunOnceExecuteOnce]]", "[[RtlRunOnceInitialize]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nc-ntddk-rtl_run_once_init_fn"
---

## 공식 설명

> The RunOnceInitialization routine performs a one-time initialization operation.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Called at IRQL <= APC_LEVEL. |
| 최소 지원 | Drivers can implement the RunOnceInitialization routine only on Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RunOnce` | in, out | A pointer to the RTL_RUN_ONCE one-time initialization structure that the driver previously passed as a parameter to the RtlRunOnceExecuteOnce routine that called this *RunOnceInitialization* routine. | [[RtlRunOnceExecuteOnce]] |
| `Parameter` | in, out | The *Parameter* value that the driver passed to the RtlRunOnceExecuteOnce routine that called this *RunOnceInitialization* routine. | [[RtlRunOnceExecuteOnce]] |
| `Context` | out | A pointer to a PVOID variable to which the routine writes the initialization data. |  |

## 반환값

The *RunOnceInitialization* routine returns a nonzero value to indicate success, and returns zero to indicate failure.

## 출처

- Microsoft Learn: [RTL_RUN_ONCE_INIT_FN](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nc-ntddk-rtl_run_once_init_fn)
