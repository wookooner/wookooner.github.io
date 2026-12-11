---
title: "WDFTIMER"
ko: "WDF 타이머 핸들"
kind: "type"
aliases: []
summary: "프레임워크가 관리하는 타이머 객체를 식별하는 핸들이다."
defined_in: "Echo KMDF 샘플 · 큐와 타이머"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

프레임워크가 관리하는 타이머 객체를 식별하는 핸들이다.

## 헷갈리는 점

타이머 주기 값이나 만료 시 호출할 콜백 포인터와 다르다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `WDFTIMER` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
