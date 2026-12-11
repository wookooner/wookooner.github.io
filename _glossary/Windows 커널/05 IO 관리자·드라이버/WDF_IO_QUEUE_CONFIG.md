---
title: "WDF_IO_QUEUE_CONFIG"
ko: "WDF I/O 큐 설정 구조체"
kind: "struct"
aliases: []
summary: "큐의 디스패치 방식과 요청 종류별 콜백 등 생성 시 사용할 설정을 담는다."
defined_in: "wdfio.h"
related: ["[[WdfIoQueueCreate]]", "[[KMDF]]", "[[EvtIoDeviceControl]]"]
status: "draft"
---

## 어떻게 쓰이나

Echo는 기본 큐 설정을 순차 디스패치로 초기화하고 EvtIoRead와 EvtIoWrite를 채운다.

## 헷갈리는 점

설정 구조체는 동작 중인 큐 핸들이 아니다. 큐 범위 동기화는 별도의 객체 속성에서 설정한다.

## 확인 방법

queue.c의 queueConfig와 queueAttributes가 WdfIoQueueCreate의 어느 인수에 들어가는지 구분한다. [원문 확인](https://github.com/microsoft/Windows-driver-samples/blob/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync/queue.c)
