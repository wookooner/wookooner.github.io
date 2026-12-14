---
title: "KeLeaveGuardedRegion"
ko: "가드 리전 종료"
kind: function
summary: "KeLeaveGuardedRegion 루틴이 KeEnterGuardedRegion으로 진입한 guarded region을 빠져나오는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keleaveguardedregion"
---

## 공식 설명

> Learn how the KeLeaveGuardedRegion routine exits a guarded region entered by KeEnterGuardedRegion.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Server 2003 and later versions of Windows. |

## 출처

- Microsoft Learn: [KeLeaveGuardedRegion](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keleaveguardedregion)
