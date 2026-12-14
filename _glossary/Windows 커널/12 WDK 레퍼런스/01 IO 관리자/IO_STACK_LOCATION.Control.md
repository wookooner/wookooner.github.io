---
title: "IO_STACK_LOCATION.Control"
ko: "제어 플래그"
kind: field
summary: "드라이버는 이 멤버를 확인하여 SL_PENDING_RETURNED가 설정되었는지, 그리고 어떤 조건에서 *CompletionRoutine*이 호출되는지 판단할 수 있다."
defined_in: "IO_STACK_LOCATION의 필드 (wdm.h)"
related: ["[[IO_STACK_LOCATION]]", "[[IoSetCompletionRoutine]]", "[[IoSetCompletionRoutineEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location"
---

## 공식 설명

> Drivers can check this member to determine whether it is set with SL_PENDING_RETURNED and under what conditions the *CompletionRoutine* is called.

- 소속: [[IO_STACK_LOCATION]] (`wdm.h`)

## 출처

- Microsoft Learn: [IO_STACK_LOCATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location)
