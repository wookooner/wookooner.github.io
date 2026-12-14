---
title: "KeRegisterBugCheckCallback"
ko: "버그 체크 콜백 등록"
kind: function
summary: "KeRegisterBugCheckCallback 루틴은 운영체제가 버그 체크를 발생시킬 때 실행되는 BugCheckCallback 루틴을 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeDeregisterBugCheckCallback]]", "[[KeInitializeCallbackRecord]]", "[[KeRegisterBugCheckReasonCallback]]", "[[DRIVER_UNLOAD]]", "[[KBUGCHECK_CALLBACK_ROUTINE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisterbugcheckcallback"
---

## 공식 설명

> The KeRegisterBugCheckCallback routine registers a BugCheckCallback routine, which executes when the operating system issues a bug check.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackRecord` | out | Pointer to a callback record that was previously initialized by KeInitializeCallbackRecord, for which the caller provides nonpaged storage. | [[KeInitializeCallbackRecord]] |
| `CallbackRoutine` | in | Pointer to the driver-supplied KBUGCHECK_CALLBACK_ROUTINE callback function. | [[KBUGCHECK_CALLBACK_ROUTINE]] |
| `Buffer` | in, optional | Pointer to a caller-supplied buffer, which must be in resident memory, such as nonpaged pool. |  |
| `Length` | in | Specifies the size in bytes of the caller-allocated buffer. |  |
| `Component` | in | Pointer to a null-terminated ANSI string that identifies the caller. |  |

## 반환값

KeRegisterBugCheckCallback returns TRUE if the caller-supplied routine is successfully added to the set of registered bug-check callbacks; otherwise, it returns FALSE.

## 출처

- Microsoft Learn: [KeRegisterBugCheckCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisterbugcheckcallback)
