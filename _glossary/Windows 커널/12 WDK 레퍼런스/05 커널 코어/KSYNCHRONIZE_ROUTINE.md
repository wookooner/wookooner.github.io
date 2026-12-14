---
title: "KSYNCHRONIZE_ROUTINE"
ko: "동기화 임계 구역 루틴"
kind: function
summary: "SynchCritSection 루틴은 드라이버의 InterruptService 루틴과 공유하는 하드웨어 리소스나 드라이버 데이터에 접근하는 데 사용된다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[ntoskrnl.exe]]"
related: ["[[KeSynchronizeExecution]]", "[[IoConnectInterrupt]]", "[[KSERVICE_ROUTINE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-ksynchronize_routine"
---

## 공식 설명

> The SynchCritSection routine is used to access hardware resources or driver data that are shared with a driver's InterruptService routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at DIRQL (see Remarks section). |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SynchronizeContext` | in | Caller-supplied context information, specified by the driver's call to KeSynchronizeExecution. | [[KeSynchronizeExecution]] |

## 반환값

If the routine's operation succeeds, the routine should return TRUE; otherwise, it should return FALSE.

## 출처

- Microsoft Learn: [KSYNCHRONIZE_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-ksynchronize_routine)
