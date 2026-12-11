---
title: "WdfIoQueueStart"
ko: "큐 전달 시작"
kind: "function"
aliases: []
summary: "중지된 큐가 요청을 받아 전달하는 동작을 재개하게 한다."
defined_in: "WDF 큐 API"
related: ["[[WdfIoQueueCreate]]"]
status: "draft"
---

## 어떻게 쓰이나

중지된 큐가 요청을 받아 전달하는 동작을 재개하게 한다.

## 헷갈리는 점

장치 전체를 다시 초기화하는 호출이 아니다.

## 확인 방법

[Dispatching Methods for I/O Requests - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/dispatching-methods-for-i-o-requests)에서 `WdfIoQueueStart` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nf-wdfio-wdfioqueuestart).
