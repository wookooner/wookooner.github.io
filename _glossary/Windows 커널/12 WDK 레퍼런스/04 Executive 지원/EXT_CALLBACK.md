---
title: "EXT_CALLBACK"
ko: "EX_TIMER 만료 콜백"
kind: function
summary: "ExTimerCallback 콜백 루틴은 EX_TIMER 타이머 객체의 시간 간격이 만료된 후 실행된다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[Executive Support]]"
related: ["[[ExAllocateTimer]]", "[[ExCancelTimer]]", "[[ExSetTimer]]", "[[KeWaitForMultipleObjects]]", "[[KeWaitForSingleObject]]", "[[ExDeleteTimer]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-ext_callback"
---

## 공식 설명

> An ExTimerCallback callback routine runs after an EX_TIMER timer object's time interval expires.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at DISPATCH_LEVEL. |
| 최소 지원 | Available starting with Windows 8.1. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Timer` | in | A pointer to an EX_TIMER structure. | [[ExAllocateTimer]] |
| `Context` | in | The context value that your driver previously supplied as the *CallbackContext* parameter of the ExAllocateTimer routine. | [[ExAllocateTimer]] |

## 출처

- Microsoft Learn: [EXT_CALLBACK](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-ext_callback)
