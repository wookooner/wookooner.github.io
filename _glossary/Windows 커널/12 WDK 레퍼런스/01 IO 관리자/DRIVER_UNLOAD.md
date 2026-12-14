---
title: "DRIVER_UNLOAD"
ko: "Unload 루틴"
kind: function
summary: "Unload 루틴은 시스템이 드라이버를 언로드하기 전에 필요한 작업을 수행한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[I/O Manager]]"
related: ["[[DRIVER_OBJECT]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_unload"
---

## 공식 설명

> The Unload routine performs any operations that are necessary before the system unloads the driver.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at PASSIVE_LEVEL. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | Caller-supplied pointer to a DRIVER_OBJECT structure. | [[DRIVER_OBJECT]] |

## 출처

- Microsoft Learn: [DRIVER_UNLOAD](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-driver_unload)
