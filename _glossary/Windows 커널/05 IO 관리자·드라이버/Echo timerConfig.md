---
title: "Echo timerConfig"
ko: "Echo 타이머 설정 변수"
kind: "variable"
aliases: []
summary: "타이머를 만들 때 주기와 콜백 등 타이머 동작에 관한 값을 준비한다."
defined_in: "Echo KMDF AutoSync · 큐 초기화"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

타이머를 만들 때 주기와 콜백 등 타이머 동작에 관한 값을 준비한다.

## 헷갈리는 점

객체 수명과 부모를 지정하는 timerAttributes와 역할이 다르다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `timerConfig` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
