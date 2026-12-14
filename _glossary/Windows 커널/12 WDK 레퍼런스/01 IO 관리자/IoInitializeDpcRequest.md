---
title: "IoInitializeDpcRequest"
ko: "DpcForIsr 루틴 등록"
kind: function
summary: "IoInitializeDpcRequest 루틴은 드라이버가 제공한 DpcForIsr 루틴을 등록한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinitializedpcrequest"
---

## 공식 설명

> The IoInitializeDpcRequest routine registers a driver-supplied DpcForIsr routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Supplies a pointer to the DEVICE_OBJECT structure representing the physical device that generates interrupts. |  |
| `DpcRoutine` | in | Supplies a pointer to the driver-supplied DpcForIsr routine. |  |

## 출처

- Microsoft Learn: [IoInitializeDpcRequest](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinitializedpcrequest)
