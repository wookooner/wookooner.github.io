---
title: "IO_CONNECT_INTERRUPT_PARAMETERS"
ko: "인터럽트 연결 매개변수"
kind: struct
summary: "IO_CONNECT_INTERRUPT_PARAMETERS 구조체는 드라이버가 인터럽트 서비스 루틴(ISR)을 등록하기 위해 IoConnectInterruptEx 루틴에 제공하는 매개변수를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_connect_interrupt_parameters"
---

## 공식 설명

> The IO_CONNECT_INTERRUPT_PARAMETERS structure contains the parameters that a driver supplies to the IoConnectInterruptEx routine to register an interrupt service routine (ISR).

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[IO_CONNECT_INTERRUPT_PARAMETERS.Version|Version]] — 연결 작업 버전
- [[IO_CONNECT_INTERRUPT_PARAMETERS.FullySpecified|FullySpecified]] — 완전 지정 매개변수
- [[IO_CONNECT_INTERRUPT_PARAMETERS.LineBased|LineBased]] — 라인 기반 매개변수
- [[IO_CONNECT_INTERRUPT_PARAMETERS.MessageBased|MessageBased]] — 메시지 기반 매개변수

## 출처

- Microsoft Learn: [IO_CONNECT_INTERRUPT_PARAMETERS](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_connect_interrupt_parameters)
