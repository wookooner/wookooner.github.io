---
title: "WdfIoQueueCreate"
ko: "WDF I/O 큐 생성"
kind: "function"
aliases: []
summary: "대상 장치와 큐 설정을 받아 프레임워크 I/O 큐를 생성한다."
defined_in: "wdfio.h"
related: ["[[WDF_IO_QUEUE_CONFIG]]", "[[KMDF]]"]
status: "draft"
---

## 어떻게 쓰이나

Echo에서는 장치 생성 이후 호출한다. 큐를 만든 뒤 큐 핸들로 샘플 전용 컨텍스트를 얻는다.

## 헷갈리는 점

순차 큐라는 사실만으로 모든 타이머·취소 콜백이 직렬화된다고 결론짓지 않는다.

## 확인 방법

요청 전달 방식과 SynchronizationScope를 각각 찾아 비교한다. [원문 확인](https://github.com/microsoft/Windows-driver-samples/blob/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync/queue.c)
