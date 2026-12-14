---
title: "IoReserveKsrPersistentMemoryEx"
ko: "내부용 예약 함수"
kind: function
summary: "Microsoft는 IoReserveKsrPersistentMemoryEx 함수를 내부 용도로만 예약해 두었으며 코드에서 사용하면 안 된다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreserveksrpersistentmemoryex"
---

## 공식 설명

> Microsoft reserves the IoReserveKsrPersistentMemoryEx function for internal use only. Don't use this function in your code.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` |  |  |  |
| `PhysicalDeviceId` |  |  |  |
| `DataVersion` |  |  |  |
| `Flags` |  |  |  |

## 출처

- Microsoft Learn: [IoReserveKsrPersistentMemoryEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreserveksrpersistentmemoryex)
