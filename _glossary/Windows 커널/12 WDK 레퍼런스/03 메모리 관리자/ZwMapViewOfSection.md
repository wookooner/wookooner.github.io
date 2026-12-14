---
title: "ZwMapViewOfSection"
ko: "섹션 뷰 매핑"
kind: function
summary: "섹션의 뷰를 대상 프로세스의 가상 주소 공간에 매핑한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ZwCreateSection]]", "[[ZwOpenSection]]", "[[ZwMapViewOfSectionEx]]", "[[ZwUnmapViewOfSection]]", "[[MmAllocatePagesForMdlEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwmapviewofsection"
---

## 공식 설명

> The ZwMapViewOfSection routine maps a view of a section into the virtual address space of a subject process.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SectionHandle` | in | Handle to a section object. | [[ZwCreateSection]], [[ZwOpenSection]] |
| `ProcessHandle` | in | Handle to the object that represents the process that the view should be mapped into. |  |
| `BaseAddress` | in, out | Pointer to a variable that receives the base address of the view. |  |
| `ZeroBits` | in | Specifies the number of high-order address bits that must be zero in the base address of the section view. |  |
| `CommitSize` | in | Specifies the size, in bytes, of the initially committed region of the view. *CommitSize* is meaningful only for page-file backed sections and is rounded up to the nearest multiple of PAGE_SIZE. |  |
| `SectionOffset` | in, out, optional | A pointer to a variable that receives the offset, in bytes, from the beginning of the section to the view. |  |
| `ViewSize` | in, out | A pointer to a SIZE_T variable. |  |
| `InheritDisposition` | in | Specifies how the view is to be shared with child processes. |  |
| `AllocationType` | in | Specifies a set of flags that describes the type of allocation to be performed for the specified region of pages. |  |
| `Win32Protect` | in | Specifies the page protection to be applied to the mapped view. |  |

## 반환값

ZwMapViewOfSection returns an NTSTATUS value.

## 출처

- Microsoft Learn: [ZwMapViewOfSection](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwmapviewofsection)
