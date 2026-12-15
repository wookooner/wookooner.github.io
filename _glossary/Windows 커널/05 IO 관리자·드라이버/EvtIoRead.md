---
title: "EvtIoRead"
ko: "읽기 요청 콜백"
kind: "function"
decl: driver_impl
aliases: []
summary: "큐에서 전달된 읽기 요청을 드라이버가 처리하는 콜백 역할이다."
defined_in: "드라이버가 구현 · 함수 형식 EVT_WDF_IO_QUEUE_IO_READ (wdfio.h)"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

큐에서 전달된 읽기 요청을 드라이버가 처리하는 콜백 역할이다.

## 헷갈리는 점

인수로 받는 길이가 실제로 반환한 바이트 수를 보장하지는 않는다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 `EvtIoRead` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nc-wdfio-evt_wdf_io_queue_io_read).
