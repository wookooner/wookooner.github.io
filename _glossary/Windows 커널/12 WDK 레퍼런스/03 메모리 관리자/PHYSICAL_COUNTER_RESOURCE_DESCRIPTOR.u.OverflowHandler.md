---
title: "PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR.u.OverflowHandler"
ko: "오버플로 핸들러 루틴"
kind: field
summary: "연결된 하드웨어 카운터(다른 PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR가 지정)가 오버플로될 때 호출되는, 드라이버가 제공하는 *PPHYSICAL_COUNTER_OVERFLOW_HANDLER* 루틴에 대한 포인터이다."
defined_in: "PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR의 필드 (ntddk.h)"
related: ["[[PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_physical_counter_resource_descriptor"
---

## 공식 설명

> A pointer to the driver-supplied *PPHYSICAL_COUNTER_OVERFLOW_HANDLER* routine that will be called when an associated hardware counter (specified by another PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR) overflows.

- 소속: [[PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR]] (`ntddk.h`)

## 출처

- Microsoft Learn: [PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_physical_counter_resource_descriptor)
