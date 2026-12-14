---
title: "KeDeregisterBugCheckReasonCallback"
ko: "버그 체크 사유 콜백 제거"
kind: function
summary: "KeDeregisterBugCheckReasonCallback 루틴은 KeRegisterBugCheckReasonCallback으로 등록한 콜백 루틴을 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kederegisterbugcheckreasoncallback"
---

## 공식 설명

> The KeDeregisterBugCheckReasonCallback routine removes a callback routine that was registered by KeRegisterBugCheckReasonCallback.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP Service Pack 1 (SP1), Windows Server 2003, and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackRecord` | in, out | Pointer to a KBUGCHECK_REASON_CALLBACK_RECORD structure. |  |

## 반환값

KeDeregisterBugCheckReasonCallback returns TRUE if the callback is successfully removed.

## 출처

- Microsoft Learn: [KeDeregisterBugCheckReasonCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kederegisterbugcheckreasoncallback)
