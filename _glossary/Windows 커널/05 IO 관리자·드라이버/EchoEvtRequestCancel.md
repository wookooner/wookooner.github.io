---
title: "EchoEvtRequestCancel"
ko: "Echo 요청 취소 콜백"
kind: "function"
aliases: []
summary: "Echo에서 취소 처리 책임을 넘겨받은 보류 요청을 정리하고 취소 결과로 완료한다."
defined_in: "Echo KMDF AutoSync 샘플"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

Echo에서 취소 처리 책임을 넘겨받은 보류 요청을 정리하고 취소 결과로 완료한다.

## 헷갈리는 점

요청의 취소 가능 표시 자체와 콜백이 실제 호출되는 사건은 다르다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `EchoEvtRequestCancel` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
