---
title: "KeRegisterBugCheckReasonCallback"
ko: "버그 체크 사유 콜백 등록"
kind: function
summary: "KeRegisterBugCheckReasonCallback 루틴은 운영체제가 버그 체크를 발생시킬 때 실행되는 KbCallbackDumpIo, KbCallbackSecondaryDumpData 또는 KbCallbackAddPages 루틴을 등록한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeDeregisterBugCheckReasonCallback]]", "[[KeRegisterBugCheckCallback]]", "[[DRIVER_UNLOAD]]", "[[KBUGCHECK_REASON_CALLBACK_RECORD]]", "[[KBUGCHECK_REASON_CALLBACK_ROUTINE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisterbugcheckreasoncallback"
---

## 공식 설명

> The KeRegisterBugCheckReasonCallback routine registers a KbCallbackDumpIo, KbCallbackSecondaryDumpData, or KbCallbackAddPages routine, which executes when the operating system issues a bug check.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP Service Pack 1 (SP1), Windows Server 2003, and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackRecord` | out | A pointer to a KBUGCHECK_REASON_CALLBACK_RECORD structure that was initialized by a call to the KeInitializeCallbackRecord routine described in the Windows kernel macros. | [[KBUGCHECK_REASON_CALLBACK_RECORD]] |
| `CallbackRoutine` | in | A pointer to a callback routine of type KBUGCHECK_REASON_CALLBACK_ROUTINE to register. | [[KBUGCHECK_REASON_CALLBACK_ROUTINE]] |
| `Reason` | in | An enumeration of type KBUGCHECK_CALLBACK_REASON that specifies the type of callback routine that *CallbackRoutine* points to. |  |
| `Component` | in | A pointer to a null-terminated ANSI string that identifies the caller. |  |

## 반환값

KeRegisterBugCheckReasonCallback returns TRUE if the callback routine is successfully registered; otherwise, it returns FALSE.

## 출처

- Microsoft Learn: [KeRegisterBugCheckReasonCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisterbugcheckreasoncallback)
