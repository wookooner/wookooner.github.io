---
title: "Echo QUEUE_CONTEXT"
ko: "Echo 큐별 상태 구조체"
kind: "struct"
aliases: []
summary: "Echo AutoSync가 큐마다 보관하는 데이터·타이머·요청 상태를 정의한 샘플 전용 구조체다."
defined_in: "Echo KMDF · AutoSync/queue.h"
related: ["[[WdfIoQueueCreate]]", "[[Echo CurrentRequest]]"]
status: "draft"
---

## 어떻게 쓰이나

QueueGetContext로 큐에 연결된 컨텍스트를 얻는다. Buffer와 Length는 저장 데이터, CurrentRequest는 보류 중인 요청에 속한다.

## 헷갈리는 점

QUEUE_CONTEXT라는 철자가 같아도 다른 드라이버의 구조체 정의까지 같다는 뜻이 아니다.

## 확인 방법

queue.h의 필드 타입을 queue.c에서 대입하는 값과 대조한다. [원문 확인](https://github.com/microsoft/Windows-driver-samples/blob/bc620750290b6bd463a8168ade5e54255ab9cac7/general/echo/kmdf/driver/AutoSync/queue.h)
