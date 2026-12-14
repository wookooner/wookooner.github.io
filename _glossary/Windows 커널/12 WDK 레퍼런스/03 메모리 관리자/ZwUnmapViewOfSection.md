---
title: "ZwUnmapViewOfSection"
ko: "섹션 뷰 매핑 해제"
kind: function
summary: "대상 프로세스의 가상 주소 공간에서 섹션의 뷰를 매핑 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ZwMapViewOfSection]]", "[[ZwOpenSection]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwunmapviewofsection"
---

## 공식 설명

> The ZwUnmapViewOfSection routine unmaps a view of a section from the virtual address space of a subject process.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcessHandle` | in | Handle to a process object that was previously passed to ZwMapViewOfSection. | [[ZwMapViewOfSection]] |
| `BaseAddress` | in, optional | Pointer to the base virtual address of the view to unmap. |  |

## 반환값

ZwUnmapViewOfSection returns an NTSTATUS value.

## 출처

- Microsoft Learn: [ZwUnmapViewOfSection](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-zwunmapviewofsection)
