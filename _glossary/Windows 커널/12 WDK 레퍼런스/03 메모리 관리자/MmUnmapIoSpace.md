---
title: "MmUnmapIoSpace"
ko: "MmMapIoSpace 매핑 해제"
kind: function
summary: "MmUnmapIoSpace 루틴은 MmMapIoSpace로 이전에 매핑한 지정 물리 주소 범위의 매핑을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunmapiospace"
---

## 공식 설명

> The MmUnmapIoSpace routine unmaps a specified range of physical addresses previously mapped by MmMapIoSpace.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BaseAddress` | in | Pointer to the base virtual address to which the physical pages were mapped. |  |
| `NumberOfBytes` | in | Specifies the number of bytes that were mapped. |  |

## 출처

- Microsoft Learn: [MmUnmapIoSpace](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmunmapiospace)
