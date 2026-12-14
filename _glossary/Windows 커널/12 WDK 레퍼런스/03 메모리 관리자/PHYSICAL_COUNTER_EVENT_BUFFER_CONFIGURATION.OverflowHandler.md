---
title: "PHYSICAL_COUNTER_EVENT_BUFFER_CONFIGURATION.OverflowHandler"
ko: "오버플로 처리기 포인터"
kind: field
summary: "이벤트 버퍼 항목이 버퍼의 임계값에 도달하면 호출되는, 드라이버가 제공한 *PPHYSICAL_COUNTER_EVENT_BUFFER_OVERFLOW_HANDLER 루틴에 대한 포인터이다."
defined_in: "PHYSICAL_COUNTER_EVENT_BUFFER_CONFIGURATION의 필드 (ntddk.h)"
related: ["[[PHYSICAL_COUNTER_EVENT_BUFFER_CONFIGURATION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-physical_counter_event_buffer_configuration"
---

## 공식 설명

> A pointer to the driver-supplied *PPHYSICAL_COUNTER_EVENT_BUFFER_OVERFLOW_HANDLER routine that will be called when the event buffer entries reach a threshold in the event buffer.

- 소속: [[PHYSICAL_COUNTER_EVENT_BUFFER_CONFIGURATION]] (`ntddk.h`)

## 출처

- Microsoft Learn: [PHYSICAL_COUNTER_EVENT_BUFFER_CONFIGURATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-physical_counter_event_buffer_configuration)
