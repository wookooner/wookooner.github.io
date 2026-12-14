---
title: "IO_DISCONNECT_INTERRUPT_PARAMETERS"
ko: "인터럽트 연결 해제 매개변수"
kind: struct
summary: "IO_DISCONNECT_INTERRUPT_PARAMETERS 구조체는 IoDisconnectInterruptEx로 인터럽트 처리 루틴의 등록을 해제할 때의 매개변수를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_disconnect_interrupt_parameters"
---

## 공식 설명

> The IO_DISCONNECT_INTERRUPT_PARAMETERS structure describes the parameters when unregistering an interrupt-handling routine with IoDisconnectInterruptEx.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[IO_DISCONNECT_INTERRUPT_PARAMETERS.Version|Version]] — 연결 해제 작업 버전
- [[IO_DISCONNECT_INTERRUPT_PARAMETERS.ConnectionContext|ConnectionContext]] — 연결 컨텍스트
- [[IO_DISCONNECT_INTERRUPT_PARAMETERS.ConnectionContext.Generic|ConnectionContext.Generic]] — 일반 포인터
- [[IO_DISCONNECT_INTERRUPT_PARAMETERS.ConnectionContext.InterruptObject|ConnectionContext.InterruptObject]] — 인터럽트 객체
- [[IO_DISCONNECT_INTERRUPT_PARAMETERS.ConnectionContext.InterruptMessageTable|ConnectionContext.InterruptMessageTable]] — 인터럽트 메시지 테이블

## 출처

- Microsoft Learn: [IO_DISCONNECT_INTERRUPT_PARAMETERS](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_disconnect_interrupt_parameters)
