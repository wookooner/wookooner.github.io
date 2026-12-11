---
title: "WdfIoQueueDispatchSequential"
ko: "순차 전달 방식"
kind: "constant"
aliases: []
summary: "프레임워크가 이 큐의 요청을 드라이버에 한 번에 하나씩 제시하도록 한다."
defined_in: "WDF 큐 초기화"
related: ["[[WDF_IO_QUEUE_CONFIG]]"]
status: "draft"
---

## 어떻게 쓰이나

프레임워크가 이 큐의 요청을 드라이버에 한 번에 하나씩 제시하도록 한다.

## 헷갈리는 점

드라이버 전체의 모든 큐와 타이머가 직렬화된다는 뜻은 아니다.

## 확인 방법

[WdfIoQueueCreate function (wdfio.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdfio/nf-wdfio-wdfioqueuecreate)에서 `WdfIoQueueDispatchSequential` 표기를 확인한다.
