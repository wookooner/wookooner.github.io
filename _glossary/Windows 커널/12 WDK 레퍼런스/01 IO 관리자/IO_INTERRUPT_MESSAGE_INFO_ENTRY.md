---
title: "IO_INTERRUPT_MESSAGE_INFO_ENTRY"
ko: "메시지 신호 인터럽트 항목"
kind: struct
summary: "IO_INTERRUPT_MESSAGE_INFO_ENTRY 구조체는 단일 메시지 신호 인터럽트의 속성을 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_interrupt_message_info_entry"
---

## 공식 설명

> The IO_INTERRUPT_MESSAGE_INFO_ENTRY structure describes the properties of a single message-signaled interrupt.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[IO_INTERRUPT_MESSAGE_INFO_ENTRY.MessageAddress|MessageAddress]] — 메시지 주소
- [[IO_INTERRUPT_MESSAGE_INFO_ENTRY.TargetProcessorSet|TargetProcessorSet]] — 대상 프로세서 집합
- [[IO_INTERRUPT_MESSAGE_INFO_ENTRY.InterruptObject|InterruptObject]] — 인터럽트 객체
- [[IO_INTERRUPT_MESSAGE_INFO_ENTRY.MessageData|MessageData]] — 메시지 데이터
- [[IO_INTERRUPT_MESSAGE_INFO_ENTRY.Vector|Vector]] — 인터럽트 벡터
- [[IO_INTERRUPT_MESSAGE_INFO_ENTRY.Irql|Irql]] — 장치 IRQL
- [[IO_INTERRUPT_MESSAGE_INFO_ENTRY.Mode|Mode]] — 인터럽트 모드
- [[IO_INTERRUPT_MESSAGE_INFO_ENTRY.Polarity|Polarity]] — 인터럽트 극성

## 출처

- Microsoft Learn: [IO_INTERRUPT_MESSAGE_INFO_ENTRY](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_interrupt_message_info_entry)
