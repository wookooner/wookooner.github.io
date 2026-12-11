---
title: "Echo deviceContext"
ko: "Echo 장치 컨텍스트 포인터 변수"
kind: "variable"
aliases: []
summary: "장치 객체에 부착된 샘플 전용 상태에 접근하는 포인터다."
defined_in: "Echo KMDF AutoSync · 큐 초기화"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

장치 객체에 부착된 샘플 전용 상태에 접근하는 포인터다.

## 헷갈리는 점

요청을 보관하는 큐 컨텍스트와 연결 대상이 다르다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `deviceContext` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
