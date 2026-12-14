---
title: "KSERVICE_ROUTINE"
ko: "인터럽트 서비스 루틴"
kind: function
summary: "InterruptService 루틴(ISR)은 장치 인터럽트를 신속히 서비스하고 필요하면 수신 데이터의 인터럽트 후 처리를 예약한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[ntoskrnl.exe]]"
related: ["[[IoConnectInterrupt]]", "[[IoConnectInterruptEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-kservice_routine"
---

## 공식 설명

> The InterruptService routine (ISR) quickly services a device interrupt and schedules post-interrupt processing of received data, if necessary.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at DIRQL (see Remarks section). |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Interrupt` | in | Caller-supplied pointer to the KINTERRUPT structure for the interrupt. |  |
| `ServiceContext` | in | Caller-supplied pointer to context information, specified in a previous call to IoConnectInterrupt or IoConnectInterruptEx. | [[IoConnectInterrupt]], [[IoConnectInterruptEx]] |

## 반환값

If the routine determines that the interrupt did not come from one of the driver's devices, it must return FALSE.

## 출처

- Microsoft Learn: [KSERVICE_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-kservice_routine)
