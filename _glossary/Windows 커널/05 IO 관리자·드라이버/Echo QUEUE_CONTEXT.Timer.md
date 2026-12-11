---
title: "Echo QUEUE_CONTEXT.Timer"
ko: "Echo 큐의 타이머 핸들"
kind: "field"
aliases: []
summary: "큐에 연관된 프레임워크 타이머 객체를 참조하는 필드다."
defined_in: "Echo KMDF AutoSync · QUEUE_CONTEXT"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

큐에 연관된 프레임워크 타이머 객체를 참조하는 필드다.

## 헷갈리는 점

반복 주기나 남은 시간의 숫자 값이 아니다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `Timer` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
