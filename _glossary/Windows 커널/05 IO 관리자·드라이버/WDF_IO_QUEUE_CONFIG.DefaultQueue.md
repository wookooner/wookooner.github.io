---
title: "WDF_IO_QUEUE_CONFIG.DefaultQueue"
ko: "기본 큐 지정 값"
kind: "field"
aliases: []
summary: "이 설정으로 만들 큐를 해당 장치의 기본 I/O 큐로 지정할지 나타낸다."
defined_in: "WDF_IO_QUEUE_CONFIG 구조체의 멤버"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

이 설정으로 만들 큐를 해당 장치의 기본 I/O 큐로 지정할지 나타낸다.

## 헷갈리는 점

EvtIoDefault라는 콜백 포인터와는 다른 필드다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 구성원 표의 `DefaultQueue` 표기를 확인한다.
