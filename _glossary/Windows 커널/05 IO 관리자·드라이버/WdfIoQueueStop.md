---
title: "WdfIoQueueStop"
ko: "큐 전달 중지"
kind: "function"
aliases: []
summary: "지정한 큐에서 추가 요청을 드라이버로 전달하는 동작을 중지한다."
defined_in: "WDF 큐 API"
related: ["[[WdfIoQueueCreate]]"]
status: "draft"
---

## 어떻게 쓰이나

지정한 큐에서 추가 요청을 드라이버로 전달하는 동작을 중지한다.

## 헷갈리는 점

이미 드라이버에 전달된 모든 요청을 강제로 취소하는 동작과 다르다.

## 확인 방법

[Dispatching Methods for I/O Requests - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/dispatching-methods-for-i-o-requests)에서 `WdfIoQueueStop` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nf-wdfio-wdfioqueuestop).
