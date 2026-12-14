---
title: "PHYSICAL_COUNTER_EVENT_BUFFER_CONFIGURATION"
ko: "이벤트 버퍼 구성 구조체"
kind: struct
summary: "PHYSICAL_COUNTER_EVENT_BUFFER_CONFIGURATION 구조체는 플랫폼의 이벤트 버퍼 구성을 설명한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Memory Manager]]"
related: ["[[PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-physical_counter_event_buffer_configuration"
---

## 공식 설명

> The PHYSICAL_COUNTER_EVENT_BUFFER_CONFIGURATION structure describes the configuration for event buffers on the platform.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |

## 필드

- [[PHYSICAL_COUNTER_EVENT_BUFFER_CONFIGURATION.OverflowHandler|OverflowHandler]] — 오버플로 처리기 포인터
- [[PHYSICAL_COUNTER_EVENT_BUFFER_CONFIGURATION.CustomEventBufferEntrySize|CustomEventBufferEntrySize]] — 이벤트 버퍼 항목 크기
- [[PHYSICAL_COUNTER_EVENT_BUFFER_CONFIGURATION.EventThreshold|EventThreshold]] — 이벤트 임계값

## 출처

- Microsoft Learn: [PHYSICAL_COUNTER_EVENT_BUFFER_CONFIGURATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-physical_counter_event_buffer_configuration)
