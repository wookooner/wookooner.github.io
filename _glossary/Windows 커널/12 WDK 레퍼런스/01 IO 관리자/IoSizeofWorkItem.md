---
title: "IoSizeofWorkItem"
ko: "IO_WORKITEM 크기 조회"
kind: function
summary: "IoSizeofWorkItem 루틴은 IO_WORKITEM 구조체의 크기를 바이트 단위로 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosizeofworkitem"
---

## 공식 설명

> The IoSizeofWorkItem routine returns the size, in bytes, of an IO_WORKITEM structure.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 반환값

IoSizeofWorkItem returns the number of bytes necessary to hold an IO_WORKITEM structure.

## 출처

- Microsoft Learn: [IoSizeofWorkItem](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosizeofworkitem)
