---
title: "EvtInterruptDpc"
ko: "WDF 인터럽트 DPC 콜백"
kind: "function"
decl: driver_impl
aliases: []
summary: "인터럽트 서비스 루틴에서 미룬 작업을 프레임워크의 DPC 경로에서 처리한다."
defined_in: "드라이버가 구현 · 함수 형식 EVT_WDF_INTERRUPT_DPC (wdfinterrupt.h)"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

인터럽트 서비스 루틴에서 미룬 작업을 프레임워크의 DPC 경로에서 처리한다.

## 헷갈리는 점

하드웨어 인터럽트를 최초로 받는 ISR 자체가 아니다.

## 확인 방법

[Dispatching Methods for I/O Requests - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/dispatching-methods-for-i-o-requests)에서 `EvtInterruptDpc` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfinterrupt/nc-wdfinterrupt-evt_wdf_interrupt_dpc).
