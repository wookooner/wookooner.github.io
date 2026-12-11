---
title: "WdfIoQueueDispatchManual"
ko: "수동 인출 방식"
kind: "constant"
aliases: []
summary: "자동 I/O 전달 대신 드라이버가 큐에서 요청을 꺼내 처리하게 한다."
defined_in: "WDF 큐 초기화"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

자동 I/O 전달 대신 드라이버가 큐에서 요청을 꺼내 처리하게 한다.

## 헷갈리는 점

요청이 대기 중인 것과 드라이버가 이미 요청을 인출한 것은 다르다.

## 확인 방법

[WdfIoQueueCreate function (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nf-wdfio-wdfioqueuecreate)에서 `WdfIoQueueDispatchManual` 표기를 확인한다.
