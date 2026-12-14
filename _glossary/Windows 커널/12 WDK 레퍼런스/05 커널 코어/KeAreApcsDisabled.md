---
title: "KeAreApcsDisabled"
ko: "APC 비활성 여부 확인"
kind: function
summary: "KeAreApcsDisabled 함수(wdm.h)는 호출 스레드가 critical region 또는 guarded region 안에 있는지 나타내는 값을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keareapcsdisabled"
---

## 공식 설명

> The KeAreApcsDisabled function (wdm.h) returns a value that indicates whether the calling thread is within a critical region or a guarded region.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 반환값

KeAreApcsDisabled returns TRUE if the thread is within a critical region or a guarded region, and FALSE otherwise.

## 출처

- Microsoft Learn: [KeAreApcsDisabled](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keareapcsdisabled)
