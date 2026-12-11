---
title: "Echo QUEUE_CONTEXT.Length"
ko: "Echo에 보관한 데이터 길이"
kind: "field"
aliases: []
summary: "큐 컨텍스트의 Buffer에서 유효한 데이터의 바이트 수를 나타낸다."
defined_in: "Echo KMDF AutoSync · QUEUE_CONTEXT"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

큐 컨텍스트의 Buffer에서 유효한 데이터의 바이트 수를 나타낸다.

## 헷갈리는 점

개별 읽기·쓰기 콜백이 인수로 받는 Length와는 다른 저장 위치다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `Length` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
