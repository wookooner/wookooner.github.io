---
title: "WDF_IO_QUEUE_CONFIG.EvtIoWrite"
ko: "큐의 쓰기 콜백 포인터"
kind: "field"
aliases: []
summary: "이 큐에서 쓰기 요청을 처리할 루틴의 주소를 담는다."
defined_in: "WDF_IO_QUEUE_CONFIG 구조체의 멤버"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

이 큐에서 쓰기 요청을 처리할 루틴의 주소를 담는다.

## 헷갈리는 점

필드에 대입할 때 요청 처리가 실행되지는 않는다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 구성원 표의 `EvtIoWrite` 표기를 확인한다.
