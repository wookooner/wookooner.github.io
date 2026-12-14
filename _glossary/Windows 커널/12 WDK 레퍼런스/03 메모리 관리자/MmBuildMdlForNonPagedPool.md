---
title: "MmBuildMdlForNonPagedPool"
ko: "비페이지 풀용 MDL 구성"
kind: function
summary: "MmBuildMdlForNonPagedPool 루틴은 비페이지 가상 메모리 버퍼를 지정하는 MDL을 받아 하위 물리 페이지를 설명하도록 갱신한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[MmGetSystemAddressForMdlSafe]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmbuildmdlfornonpagedpool"
---

## 공식 설명

> The MmBuildMdlForNonPagedPool routine receives an MDL that specifies a nonpaged virtual memory buffer, and updates it to describe the underlying physical pages.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MemoryDescriptorList` | in, out | A pointer to an MDL that specifies a virtual memory buffer in nonpaged memory. |  |

## 출처

- Microsoft Learn: [MmBuildMdlForNonPagedPool](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmbuildmdlfornonpagedpool)
