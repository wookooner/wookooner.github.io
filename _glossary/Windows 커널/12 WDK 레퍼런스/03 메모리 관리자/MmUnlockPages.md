---
title: "MmUnlockPages"
ko: "MDL 물리 페이지 잠금 해제"
kind: function
summary: "MmUnlockPages 루틴은 지정한 MDL(memory descriptor list)이 설명하는 물리 페이지의 잠금을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunlockpages"
---

## 공식 설명

> The MmUnlockPages routine unlocks the physical pages that are described by the specified memory descriptor list (MDL).

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MemoryDescriptorList` | in, out | A pointer to an MDL. |  |

## 출처

- Microsoft Learn: [MmUnlockPages](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunlockpages)
