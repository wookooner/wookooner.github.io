---
title: "MmUnmapLockedPages"
ko: "잠긴 페이지 매핑 해제"
kind: function
summary: "MmUnmapLockedPages 루틴은 앞선 MmMapLockedPages 또는 MmMapLockedPagesSpecifyCache 루틴 호출로 설정한 매핑을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunmaplockedpages"
---

## 공식 설명

> The MmUnmapLockedPages routine releases a mapping that was set up by a preceding call to the MmMapLockedPages or MmMapLockedPagesSpecifyCache routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BaseAddress` | in | Pointer to the base virtual address to which the physical pages were mapped. |  |
| `MemoryDescriptorList` | in | Pointer to an MDL. |  |

## 출처

- Microsoft Learn: [MmUnmapLockedPages](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunmaplockedpages)
