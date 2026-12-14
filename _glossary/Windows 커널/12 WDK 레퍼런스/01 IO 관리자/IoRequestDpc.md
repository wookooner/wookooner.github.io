---
title: "IoRequestDpc"
ko: "DpcForIsr 큐 삽입"
kind: function
summary: "IoRequestDpc 루틴은 인터럽트 기반 I/O 처리를 더 낮은 IRQL에서 완료하기 위해 드라이버 제공 DpcForIsr 루틴을 큐에 넣는다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iorequestdpc"
---

## 공식 설명

> The IoRequestDpc routine queues a driver-supplied DpcForIsr routine to complete interrupt-driven I/O processing at a lower IRQL.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DIRQL |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the device object for which the request that caused the interrupt is being processed. |  |
| `Irp` | in | Pointer to the current IRP for the specified device. |  |
| `Context` | in | Pointer to a driver-determined context to be passed to the DPC routine. |  |

## 출처

- Microsoft Learn: [IoRequestDpc](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iorequestdpc)
