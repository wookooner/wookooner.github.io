---
title: "WDF_IO_QUEUE_CONFIG.Settings.Parallel.NumberOfPresentedRequests"
ko: "병렬 큐의 동시 전달 한도"
kind: "field"
aliases: []
summary: "병렬 디스패치에서 프레임워크가 드라이버에 동시에 제시할 요청 수를 지정한다."
defined_in: "WDF_IO_QUEUE_CONFIG 구조체의 멤버"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

병렬 디스패치에서 프레임워크가 드라이버에 동시에 제시할 요청 수를 지정한다.

## 헷갈리는 점

큐 전체에 대기할 수 있는 요청 수와는 다르다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 구성원 표의 `Settings.Parallel.NumberOfPresentedRequests` 표기를 확인한다.
