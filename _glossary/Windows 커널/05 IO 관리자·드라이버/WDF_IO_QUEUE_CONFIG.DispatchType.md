---
title: "WDF_IO_QUEUE_CONFIG.DispatchType"
ko: "큐 요청 전달 정책"
kind: "field"
aliases: []
summary: "이 큐가 순차·병렬·수동 중 어떤 정책으로 요청을 전달할지 정한다."
defined_in: "WDF_IO_QUEUE_CONFIG 구조체의 멤버"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

이 큐가 순차·병렬·수동 중 어떤 정책으로 요청을 전달할지 정한다.

## 헷갈리는 점

큐 객체 속성의 동기화 범위와 구별한다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 구성원 표의 `DispatchType` 표기를 확인한다.
