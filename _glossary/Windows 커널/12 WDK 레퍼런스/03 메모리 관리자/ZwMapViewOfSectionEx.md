---
title: "ZwMapViewOfSectionEx"
ko: "섹션 뷰 매핑(확장)"
kind: function
summary: "ZwMapViewOfSectionEx 루틴은 섹션의 뷰를 대상 프로세스의 가상 주소 공간에 매핑한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ZwCreateSection]]", "[[ZwOpenSection]]", "[[ZwMapViewOfSection]]", "[[ZwUnmapViewOfSection]]", "[[MmAllocatePagesForMdlEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwmapviewofsectionex"
---

## 공식 설명

> The ZwMapViewOfSectionEx routine maps a view of a section into the virtual address space of a subject process.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 11, version 24H2 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SectionHandle` | in | Handle to a section object. | [[ZwCreateSection]], [[ZwOpenSection]] |
| `ProcessHandle` | in | Handle to the object that represents the process that the view should be mapped into. |  |
| `BaseAddress` | in, out | Pointer to a variable that receives the base address of the view. |  |
| `SectionOffset` | in, out, optional | A pointer to a variable that receives the offset, in bytes, from the beginning of the section to the view. |  |
| `ViewSize` | in, out | A pointer to a SIZE_T variable. |  |
| `AllocationType` | in | Specifies a set of flags that describes the type of allocation to be performed for the specified region of pages. |  |
| `PageProtection` | in | Specifies the page protection to be applied to the mapped view. |  |
| `ExtendedParameters` | in, out, optional | An optional pointer to one or more extended parameters of type MEM_EXTENDED_PARAMETER. |  |
| `ExtendedParameterCount` | in | Specifies the number of elements in the ExtendedParameters array. |  |

## 반환값

ZwMapViewOfSectionEx returns an NTSTATUS value.

## 출처

- Microsoft Learn: [ZwMapViewOfSectionEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwmapviewofsectionex)
