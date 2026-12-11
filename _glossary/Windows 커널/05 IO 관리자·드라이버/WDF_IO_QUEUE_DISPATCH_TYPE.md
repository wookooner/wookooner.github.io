---
title: "WDF_IO_QUEUE_DISPATCH_TYPE"
ko: "큐 전달 방식 열거형"
kind: "type"
aliases: []
summary: "요청을 순차로 전달할지, 병렬로 전달할지, 드라이버가 직접 꺼낼지를 지정한다."
defined_in: "WDF 큐 설정"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

요청을 순차로 전달할지, 병렬로 전달할지, 드라이버가 직접 꺼낼지를 지정한다.

## 헷갈리는 점

디스패치 방식과 이벤트 콜백에 적용되는 동기화 범위는 별개의 설정이다.

## 확인 방법

[_WDF_IO_QUEUE_CONFIG (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ns-wdfio-_wdf_io_queue_config)에서 `WDF_IO_QUEUE_DISPATCH_TYPE` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/ne-wdfio-_wdf_io_queue_dispatch_type).
