---
title: "PROCESSOR_HALT_ROUTINE"
ko: "프로세서 Halt 콜백"
kind: function
summary: "Halt 콜백 루틴은 프로세서를 유휴 상태로 전환한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-processor_halt_routine"
---

## 공식 설명

> A Halt callback routine transitions the processor to an idle state.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks. |
| 최소 지원 | Supported starting with Windows 10. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Context` | in, out, optional | A pointer to a PEP-defined processor-halt context. |  |

## 반환값

A Halt callback routine may or may not return.

## 출처

- Microsoft Learn: [PROCESSOR_HALT_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-processor_halt_routine)
