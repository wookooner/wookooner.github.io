---
title: "QueueGetContext"
ko: "Echo 큐 컨텍스트 접근자"
kind: "function"
aliases: []
summary: "Echo가 선언한 형식에 맞춰 WDF 큐 핸들에서 드라이버의 큐 컨텍스트를 얻는다."
defined_in: "Echo KMDF AutoSync 샘플"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

Echo가 선언한 형식에 맞춰 WDF 큐 핸들에서 드라이버의 큐 컨텍스트를 얻는다.

## 헷갈리는 점

새 큐나 저장 버퍼를 할당하는 함수가 아니다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `QueueGetContext` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
