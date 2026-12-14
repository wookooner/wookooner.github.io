---
title: "KMESSAGE_SERVICE_ROUTINE"
ko: "MSI 인터럽트 서비스"
kind: function
summary: "InterruptMessageService 루틴은 메시지 신호 인터럽트를 서비스한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[ntoskrnl.exe]]"
related: ["[[IO_INTERRUPT_MESSAGE_INFO]]", "[[IoConnectInterruptEx]]", "[[IoDisconnectInterruptEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-kmessage_service_routine"
---

## 공식 설명

> An InterruptMessageService routine services a message-signaled interrupt.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 최소 지원 | See Remarks section. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Interrupt` | in | A pointer to the KINTERRUPT structure for the interrupt. | [[IoConnectInterruptEx]] |
| `ServiceContext` | in | The *ServiceContext* value that the driver passed to IoConnectInterruptEx when the *InterruptMessageService* routine was registered. | [[IoConnectInterruptEx]] |
| `MessageID` |  |  |  |

## 반환값

The *InterruptMessageService* routine returns TRUE if the interrupt is one handled by the *InterruptMessageService* routine.

## 출처

- Microsoft Learn: [KMESSAGE_SERVICE_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-kmessage_service_routine)
