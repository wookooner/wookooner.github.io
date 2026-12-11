---
title: "EchoEvtIoWrite"
ko: "Echo 쓰기 처리 함수"
kind: "function"
aliases: []
summary: "Echo가 요청의 입력 데이터를 이후 읽기에서 반환할 수 있도록 보관하는 콜백 구현이다."
defined_in: "Echo KMDF AutoSync 샘플"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

Echo가 요청의 입력 데이터를 이후 읽기에서 반환할 수 있도록 보관하는 콜백 구현이다.

## 헷갈리는 점

데이터를 복사한 시점과 요청을 최종 완료하는 시점은 구분한다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `EchoEvtIoWrite` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
