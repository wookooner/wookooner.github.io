---
title: "Echo timerAttributes"
ko: "Echo 타이머 객체 속성 변수"
kind: "variable"
aliases: []
summary: "타이머 생성 시 부모 객체 등 프레임워크 객체 속성을 전달하는 지역 변수다."
defined_in: "Echo KMDF AutoSync · 큐 초기화"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

타이머 생성 시 부모 객체 등 프레임워크 객체 속성을 전달하는 지역 변수다.

## 헷갈리는 점

반복 주기나 타이머 만료 시각 자체를 보관하는 변수가 아니다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `timerAttributes` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
