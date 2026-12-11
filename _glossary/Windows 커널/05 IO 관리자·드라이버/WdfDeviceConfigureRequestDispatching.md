---
title: "WdfDeviceConfigureRequestDispatching"
ko: "요청 종류별 큐 지정"
kind: "function"
aliases: []
summary: "특정 종류의 요청을 지정한 큐로 전달하도록 장치를 설정한다."
defined_in: "WDF 큐 API"
related: ["[[WdfIoQueueCreate]]"]
status: "draft"
---

## 어떻게 쓰이나

특정 종류의 요청을 지정한 큐로 전달하도록 장치를 설정한다.

## 헷갈리는 점

큐의 순차·병렬 전달 정책을 선택하는 함수가 아니다.

## 확인 방법

[Creating I/O Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues)에서 `WdfDeviceConfigureRequestDispatching` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfdevice/nf-wdfdevice-wdfdeviceconfigurerequestdispatching).
