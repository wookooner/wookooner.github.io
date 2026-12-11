---
title: "EchoEvtIoRead"
ko: "Echo 읽기 처리 함수"
kind: "function"
aliases: []
summary: "Echo가 큐의 읽기 이벤트에 등록한 구현으로 저장된 데이터를 요청의 출력에 준비한다."
defined_in: "Echo KMDF AutoSync 샘플"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

Echo가 큐의 읽기 이벤트에 등록한 구현으로 저장된 데이터를 요청의 출력에 준비한다.

## 헷갈리는 점

같은 큐의 쓰기 처리기와 데이터가 이동하는 방향이 반대다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `EchoEvtIoRead` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
