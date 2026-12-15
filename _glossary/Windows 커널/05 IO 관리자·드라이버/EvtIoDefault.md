---
title: "EvtIoDefault"
ko: "기본 I/O 처리 콜백"
kind: "function"
decl: driver_impl
aliases: []
summary: "별도의 요청 종류별 처리기가 없는 경우 큐에서 전달한 요청을 받는다."
defined_in: "드라이버가 구현 · 함수 형식 EVT_WDF_IO_QUEUE_IO_DEFAULT (wdfio.h)"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

별도의 요청 종류별 처리기가 없는 경우 큐에서 전달한 요청을 받는다.

## 헷갈리는 점

기본 I/O 큐의 지정과 기본 처리기의 등록은 별개의 선택이다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 `EvtIoDefault` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nc-wdfio-evt_wdf_io_queue_io_default).
