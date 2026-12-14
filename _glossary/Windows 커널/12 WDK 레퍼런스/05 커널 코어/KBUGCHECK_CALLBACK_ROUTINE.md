---
title: "KBUGCHECK_CALLBACK_ROUTINE"
ko: "버그 체크 콜백"
kind: function
summary: "BugCheckCallback 루틴은 시스템이 버그 체크를 발생시킬 때마다 실행된다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[ntoskrnl.exe]]"
related: ["[[KeDeregisterBugCheckCallback]]", "[[KeRegisterBugCheckCallback]]", "[[DRIVER_UNLOAD]]", "[[KBUGCHECK_REASON_CALLBACK_ROUTINE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-kbugcheck_callback_routine"
---

## 공식 설명

> The BugCheckCallback routine is executed whenever the system issues a bug check.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at HIGH_LEVEL. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Buffer` | in | A pointer to the buffer that was specified when the callback was registered. |  |
| `Length` | in | Specifies the length, in bytes, of the buffer that is pointed to by the *Buffer* parameter. |  |

## 출처

- Microsoft Learn: [KBUGCHECK_CALLBACK_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-kbugcheck_callback_routine)
