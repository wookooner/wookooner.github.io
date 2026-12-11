---
title: "Echo queueContext"
ko: "Echo 큐 컨텍스트 포인터 변수"
kind: "variable"
aliases: []
summary: "큐 핸들에서 QueueGetContext로 얻은 드라이버 전용 상태를 가리키는 지역 포인터다."
defined_in: "Echo KMDF AutoSync · 큐 초기화"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

큐 핸들에서 QueueGetContext로 얻은 드라이버 전용 상태를 가리키는 지역 포인터다.

## 헷갈리는 점

큐의 핸들·컨텍스트의 구조체 정의·그 구조체를 가리키는 변수는 서로 다르다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `queueContext` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
