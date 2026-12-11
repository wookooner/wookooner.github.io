---
title: "WdfIoQueueStopSynchronously"
ko: "큐 전달 동기 중지"
kind: "function"
aliases: []
summary: "큐를 중지하고 이미 전달된 요청이 완료되거나 큐로 돌아올 때까지 기다린다."
defined_in: "WDF 큐 API"
related: ["[[WdfIoQueueCreate]]"]
status: "draft"
---

## 어떻게 쓰이나

큐를 중지하고 이미 전달된 요청이 완료되거나 큐로 돌아올 때까지 기다린다.

## 헷갈리는 점

즉시 반환하는 중지 방식과 달리 기다리는 쪽의 실행 문맥을 고려해야 한다.

## 확인 방법

[Dispatching Methods for I/O Requests - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/dispatching-methods-for-i-o-requests)에서 `WdfIoQueueStopSynchronously` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nf-wdfio-wdfioqueuestopsynchronously).
