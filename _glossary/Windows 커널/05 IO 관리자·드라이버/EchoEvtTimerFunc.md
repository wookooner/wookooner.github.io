---
title: "EchoEvtTimerFunc"
ko: "Echo 타이머 콜백"
kind: "function"
aliases: []
summary: "Echo의 타이머가 만료됐을 때 큐에 보관된 요청의 상태를 확인해 후속 처리를 한다."
defined_in: "Echo KMDF AutoSync 샘플"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

Echo의 타이머가 만료됐을 때 큐에 보관된 요청의 상태를 확인해 후속 처리를 한다.

## 헷갈리는 점

타이머 핸들과 콜백 함수 주소는 서로 다른 값이다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `EchoEvtTimerFunc` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
