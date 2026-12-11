---
title: "WdfDeviceGetDefaultQueue"
ko: "기본 큐 조회"
kind: "function"
aliases: []
summary: "이미 만들어진 장치의 기본 I/O 큐 핸들을 조회한다."
defined_in: "WDF 큐 API"
related: ["[[WdfIoQueueCreate]]"]
status: "draft"
---

## 어떻게 쓰이나

이미 만들어진 장치의 기본 I/O 큐 핸들을 조회한다.

## 헷갈리는 점

조회가 새 큐를 만들지는 않는다.

## 확인 방법

[Creating I/O Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues)에서 `WdfDeviceGetDefaultQueue` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfdevice/nf-wdfdevice-wdfdevicegetdefaultqueue).
