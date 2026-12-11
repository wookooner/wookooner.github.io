---
title: "WdfIoQueueReadyNotify"
ko: "수동 큐 준비 알림 등록"
kind: "function"
aliases: []
summary: "수동 큐에서 요청을 꺼낼 수 있게 됐을 때 호출할 알림을 등록한다."
defined_in: "WDF 큐 API"
related: ["[[WdfIoQueueCreate]]"]
status: "draft"
---

## 어떻게 쓰이나

수동 큐에서 요청을 꺼낼 수 있게 됐을 때 호출할 알림을 등록한다.

## 헷갈리는 점

알림 자체가 요청을 인출하거나 완료하지는 않는다.

## 확인 방법

[Dispatching Methods for I/O Requests - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/dispatching-methods-for-i-o-requests)에서 `WdfIoQueueReadyNotify` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nf-wdfio-wdfioqueuereadynotify).
