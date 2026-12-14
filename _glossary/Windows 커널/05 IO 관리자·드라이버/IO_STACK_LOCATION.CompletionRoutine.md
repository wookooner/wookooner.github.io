---
title: "IO_STACK_LOCATION.CompletionRoutine"
ko: "완료 루틴 콜백 필드"
kind: "field"
aliases: ["CompletionRoutine"]
summary: "아래 드라이버가 IRP를 완료했을 때 호출될 콜백 포인터. 같은 칸의 Context가 인자로 전달된다."
defined_in: "IO_STACK_LOCATION 구조체의 멤버"
related: ["[[IO_STACK_LOCATION]]", "[[IoSetCompletionRoutine]]", "[[IoCompleteRequest]]", "[[Use-after-free]]"]
status: "draft"
autolink: false
---

## 어떻게 쓰이나

- `IoSetCompletionRoutine`이 "다음" 칸의 이 필드와 `Context`, 호출 조건 플래그(`Control`의 `SL_INVOKE_ON_*`)를 채운다.
- IRP 완료가 스택을 거슬러 올라오며 각 칸의 완료 루틴을 조건에 맞게 호출한다.

## 헷갈리는 점

- 임의 스레드 문맥·≤ DISPATCH_LEVEL에서 불릴 수 있다. `Context` 수명 관리 실수는 [[Use-after-free]].
- `STATUS_MORE_PROCESSING_REQUIRED`를 돌려주면 완료 전파가 멈춘다.

## 확인 방법

- [_IO_STACK_LOCATION (wdm.h)](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location)
