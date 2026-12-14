---
title: "KeDeregisterBugCheckCallback"
ko: "버그 체크 콜백 제거"
kind: function
summary: "KeDeregisterBugCheckCallback 루틴은 KeRegisterBugCheckCallback으로 등록한 콜백 루틴을 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kederegisterbugcheckcallback"
---

## 공식 설명

> The KeDeregisterBugCheckCallback routine removes a callback routine that was registered by KeRegisterBugCheckCallback.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackRecord` | in, out | Pointer to a KBUGCHECK_CALLBACK_RECORD structure. |  |

## 반환값

KeDeregisterBugCheckCallback returns TRUE if the specified callback is successfully removed.

## 출처

- Microsoft Learn: [KeDeregisterBugCheckCallback](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kederegisterbugcheckcallback)
