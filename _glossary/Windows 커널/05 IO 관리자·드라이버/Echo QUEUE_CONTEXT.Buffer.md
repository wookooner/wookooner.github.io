---
title: "Echo QUEUE_CONTEXT.Buffer"
ko: "Echo에 보관한 쓰기 데이터 주소"
kind: "field"
aliases: []
summary: "Echo가 나중의 읽기에 쓰려고 큐 컨텍스트에 보관하는 버퍼 주소다."
defined_in: "Echo KMDF AutoSync · QUEUE_CONTEXT"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

Echo가 나중의 읽기에 쓰려고 큐 컨텍스트에 보관하는 버퍼 주소다.

## 헷갈리는 점

현재 요청에서 가져온 입력 또는 출력 메모리 핸들과 수명이 다르다.

## 확인 방법

수집한 「Echo AutoSync: 한국어 코드 읽기」의 `Buffer` 표기와 대조한다. [Microsoft Echo AutoSync 원본](https://github.com/microsoft/Windows-driver-samples/tree/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync). 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdf/creating-i-o-queues).
