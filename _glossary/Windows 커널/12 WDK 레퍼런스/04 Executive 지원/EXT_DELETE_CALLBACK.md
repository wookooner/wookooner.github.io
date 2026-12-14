---
title: "EXT_DELETE_CALLBACK"
ko: "EX_TIMER 삭제 콜백"
kind: function
summary: "ExTimerDeleteCallback 콜백 루틴은 운영 체제가 EX_TIMER 타이머 객체를 삭제할 때 실행된다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[Executive Support]]"
related: ["[[EXT_DELETE_PARAMETERS]]", "[[ExDeleteTimer]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-ext_delete_callback"
---

## 공식 설명

> An ExTimerDeleteCallback callback routine runs when the operating system deletes an EX_TIMER timer object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at DISPATCH_LEVEL. |
| 최소 지원 | Available starting with Windows 8.1. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Context` | in, optional | The context value from the *DeleteContext* member of the EXT_DELETE_PARAMETERS structure that your driver previously passed as an input parameter to the ExDeleteTimer routine. | [[EXT_DELETE_PARAMETERS]], [[ExDeleteTimer]] |

## 출처

- Microsoft Learn: [EXT_DELETE_CALLBACK](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-ext_delete_callback)
