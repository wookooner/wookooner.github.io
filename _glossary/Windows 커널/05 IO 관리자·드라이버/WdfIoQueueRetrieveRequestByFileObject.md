---
title: "WdfIoQueueRetrieveRequestByFileObject"
ko: "파일 객체별 요청 인출"
kind: "function"
aliases: []
summary: "지정한 파일 객체와 연관된 요청을 큐에서 꺼낸다."
defined_in: "WDF 큐 API"
related: ["[[WdfIoQueueCreate]]"]
status: "draft"
---

## 어떻게 쓰이나

지정한 파일 객체와 연관된 요청을 큐에서 꺼낸다.

## 헷갈리는 점

단순히 큐 맨 앞의 요청을 반환하는 함수와 선택 기준이 다르다.

## 확인 방법

[Dispatching Methods for I/O Requests - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/dispatching-methods-for-i-o-requests)에서 `WdfIoQueueRetrieveRequestByFileObject` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nf-wdfio-wdfioqueueretrieverequestbyfileobject).
