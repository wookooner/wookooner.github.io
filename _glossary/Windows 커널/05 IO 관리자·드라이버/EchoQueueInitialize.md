---
title: "EchoQueueInitialize"
ko: "Echo 기본 큐 초기화"
kind: "function"
aliases: []
summary: "Echo 샘플이 기본 I/O 큐의 전달 방식·콜백·컨텍스트를 구성하는 함수다."
defined_in: "Echo KMDF AutoSync 샘플"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

Echo 샘플이 기본 I/O 큐의 전달 방식·콜백·컨텍스트를 구성하는 함수다.

## 헷갈리는 점

WDF 공통 API가 아니라 샘플이 정의한 함수다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `EchoQueueInitialize` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
