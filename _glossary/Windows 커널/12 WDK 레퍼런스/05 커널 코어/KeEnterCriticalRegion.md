---
title: "KeEnterCriticalRegion"
ko: "크리티컬 리전 진입"
kind: function
summary: "KeEnterCriticalRegion 함수(wdm.h)는 일반 커널 APC의 실행을 일시적으로 비활성화하지만 special 커널 APC의 실행은 막지 않는다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keentercriticalregion"
---

## 공식 설명

> The KeEnterCriticalRegion function (wdm.h) temporarily disables the execution of normal kernel APCs, but does not prevent special kernel APCs from running.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 출처

- Microsoft Learn: [KeEnterCriticalRegion](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keentercriticalregion)
