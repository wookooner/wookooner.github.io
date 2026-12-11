---
title: "WDF_IO_QUEUE_CONFIG.EvtIoRead"
ko: "큐의 읽기 콜백 포인터"
kind: "field"
aliases: []
summary: "이 큐에서 읽기 요청을 받을 드라이버 루틴의 주소를 담는다."
defined_in: "WDF_IO_QUEUE_CONFIG 구조체의 멤버"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

이 큐에서 읽기 요청을 받을 드라이버 루틴의 주소를 담는다.

## 헷갈리는 점

콜백 역할인 EvtIoRead와 그 주소를 담는 설정 필드는 구분한다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 구성원 표의 `EvtIoRead` 표기를 확인한다.
