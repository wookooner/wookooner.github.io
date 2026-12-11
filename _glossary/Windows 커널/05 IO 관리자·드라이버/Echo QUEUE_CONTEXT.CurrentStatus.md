---
title: "Echo QUEUE_CONTEXT.CurrentStatus"
ko: "Echo 보류 요청의 완료 예정 상태"
kind: "field"
aliases: []
summary: "큐가 보류 중인 요청을 나중에 완료할 때 쓸 NTSTATUS를 기록한다."
defined_in: "Echo KMDF AutoSync · QUEUE_CONTEXT"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

큐가 보류 중인 요청을 나중에 완료할 때 쓸 NTSTATUS를 기록한다.

## 헷갈리는 점

다른 WDF API의 성공 여부를 잠시 보관하는 지역 변수 status와 구별한다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `CurrentStatus` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
