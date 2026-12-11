---
title: "Echo queueAttributes"
ko: "Echo 큐 객체 속성 변수"
kind: "variable"
aliases: []
summary: "EchoQueueInitialize에서 큐에 붙일 컨텍스트 형식, 동기화 범위, 파괴 콜백을 지정할 때 쓰는 지역 변수다."
defined_in: "Echo KMDF AutoSync · 큐 초기화"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

EchoQueueInitialize에서 큐에 붙일 컨텍스트 형식, 동기화 범위, 파괴 콜백을 지정할 때 쓰는 지역 변수다.

## 헷갈리는 점

큐의 전달 방식을 담은 queueConfig와 별도로 WdfIoQueueCreate에 전달된다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `queueAttributes` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
