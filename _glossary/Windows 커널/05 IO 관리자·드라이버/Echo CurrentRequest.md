---
title: "Echo CurrentRequest"
ko: "Echo 큐의 보류 요청"
kind: "field"
aliases: ["QUEUE_CONTEXT.CurrentRequest (Echo AutoSync)"]
summary: "Echo AutoSync가 완료를 미룬 WDFREQUEST 핸들을 보관하는 큐 컨텍스트 필드다."
defined_in: "Echo KMDF · AutoSync/queue.h"
related: ["[[Echo QUEUE_CONTEXT]]"]
status: "draft"
---

## 어떻게 쓰이나

읽기·쓰기 처리기에서 기록하고 타이머와 취소 콜백에서 확인한다. 요청을 더 이상 보관하지 않으면 NULL로 바꾼다.

## 헷갈리는 점

콜백의 지역 인수 Request와 필드가 같은 대상을 가리킬 수 있지만 보관 위치와 수명은 다르다.

## 확인 방법

queue.c에서 CurrentRequest의 대입과 해제 지점을 각각 찾는다. [원문 확인](https://github.com/microsoft/Windows-driver-samples/blob/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync/queue.c)
