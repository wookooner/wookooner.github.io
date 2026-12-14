---
title: "IO_REPORT_INTERRUPT_ACTIVE_STATE_PARAMETERS"
ko: "인터럽트 활성 상태 보고 매개변수"
kind: struct
summary: "IO_REPORT_INTERRUPT_ACTIVE_STATE_PARAMETERS 구조체는 이전 IoConnectInterruptEx 호출로 인터럽트에 연결된 등록된 인터럽트 서비스 루틴(ISR)의 연결 컨텍스트를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_report_interrupt_active_state_parameters"
---

## 공식 설명

> The IO_REPORT_INTERRUPT_ACTIVE_STATE_PARAMETERS structure contains the connection context for a registered interrupt service routine (ISR) that was connected to an interrupt or interrupts by a previous call to the IoConnectInterruptEx routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[IO_REPORT_INTERRUPT_ACTIVE_STATE_PARAMETERS.Version|Version]] — 인터럽트 연결 유형
- [[IO_REPORT_INTERRUPT_ACTIVE_STATE_PARAMETERS.ConnectionContext|ConnectionContext]] — 연결 컨텍스트 공용체
- [[IO_REPORT_INTERRUPT_ACTIVE_STATE_PARAMETERS.ConnectionContext.Generic|ConnectionContext.Generic]] — 일반 연결 컨텍스트
- [[IO_REPORT_INTERRUPT_ACTIVE_STATE_PARAMETERS.ConnectionContext.InterruptObject|ConnectionContext.InterruptObject]] — 인터럽트 객체
- [[IO_REPORT_INTERRUPT_ACTIVE_STATE_PARAMETERS.ConnectionContext.InterruptMessageTable|ConnectionContext.InterruptMessageTable]] — 인터럽트 메시지 테이블

## 출처

- Microsoft Learn: [IO_REPORT_INTERRUPT_ACTIVE_STATE_PARAMETERS](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_report_interrupt_active_state_parameters)
