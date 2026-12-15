---
title: "EvtIoCanceledOnQueue"
ko: "큐 안에서 취소된 요청 알림"
kind: "function"
decl: driver_impl
aliases: []
summary: "프레임워크 큐에 있던 요청이 취소되면 등록된 드라이버 콜백이 후속 정리를 맡는다."
defined_in: "드라이버가 구현 · 함수 형식 EVT_WDF_IO_QUEUE_IO_CANCELED_ON_QUEUE (wdfio.h)"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

프레임워크 큐에 있던 요청이 취소되면 등록된 드라이버 콜백이 후속 정리를 맡는다.

## 헷갈리는 점

이미 큐 밖에서 처리 중인 요청의 취소 콜백과 책임이 다르다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 `EvtIoCanceledOnQueue` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nc-wdfio-evt_wdf_io_queue_io_canceled_on_queue).
