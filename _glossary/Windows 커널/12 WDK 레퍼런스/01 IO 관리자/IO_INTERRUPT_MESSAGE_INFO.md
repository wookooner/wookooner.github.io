---
title: "IO_INTERRUPT_MESSAGE_INFO"
ko: "메시지 신호 인터럽트 정보"
kind: struct
summary: "IO_INTERRUPT_MESSAGE_INFO 구조체는 드라이버의 메시지 신호 인터럽트를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_interrupt_message_info"
---

## 공식 설명

> The IO_INTERRUPT_MESSAGE_INFO structure describes the driver's message-signaled interrupts.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[IO_INTERRUPT_MESSAGE_INFO.UnifiedIrql|UnifiedIrql]] — 통합 IRQL
- [[IO_INTERRUPT_MESSAGE_INFO.MessageCount|MessageCount]] — 메시지 수
- [[IO_INTERRUPT_MESSAGE_INFO.MessageInfo|MessageInfo]] — 메시지 정보 배열

## 출처

- Microsoft Learn: [IO_INTERRUPT_MESSAGE_INFO](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_interrupt_message_info)
