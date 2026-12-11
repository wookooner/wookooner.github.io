---
title: "WdfIoQueueRetrieveNextRequest"
ko: "다음 요청 인출"
kind: "function"
aliases: []
summary: "지정한 큐에서 다음으로 처리할 수 있는 요청을 가져온다."
defined_in: "WDF 큐 API"
related: ["[[WdfIoQueueCreate]]"]
status: "draft"
---

## 어떻게 쓰이나

지정한 큐에서 다음으로 처리할 수 있는 요청을 가져온다.

## 헷갈리는 점

요청을 가져오는 일과 완료 상태를 보고하는 일은 별개다.

## 확인 방법

[Dispatching Methods for I/O Requests - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/dispatching-methods-for-i-o-requests)에서 `WdfIoQueueRetrieveNextRequest` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nf-wdfio-wdfioqueueretrievenextrequest).
