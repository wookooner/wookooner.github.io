---
title: "EvtIoWrite"
ko: "쓰기 요청 콜백"
kind: "function"
decl: driver_impl
aliases: []
summary: "큐가 쓰기 요청을 드라이버에 제시할 때 호출되는 이벤트 처리 역할이다."
defined_in: "드라이버가 구현 · 함수 형식 EVT_WDF_IO_QUEUE_IO_WRITE (wdfio.h)"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

큐가 쓰기 요청을 드라이버에 제시할 때 호출되는 이벤트 처리 역할이다.

## 헷갈리는 점

입력 데이터를 읽는 시점과 요청을 완료하는 시점은 다를 수 있다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 `EvtIoWrite` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nc-wdfio-evt_wdf_io_queue_io_write).
