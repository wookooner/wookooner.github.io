---
title: "KeLeaveCriticalRegion"
ko: "크리티컬 리전 종료"
kind: function
summary: "KeLeaveCriticalRegion 루틴이 앞선 KeEnterCriticalRegion 호출로 비활성화된 일반 커널 모드 APC의 전달을 다시 활성화하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keleavecriticalregion"
---

## 공식 설명

> Learn how the KeLeaveCriticalRegion routine reenables the delivery of normal kernel-mode APCs that were disabled by a preceding call to KeEnterCriticalRegion.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 출처

- Microsoft Learn: [KeLeaveCriticalRegion](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keleavecriticalregion)
