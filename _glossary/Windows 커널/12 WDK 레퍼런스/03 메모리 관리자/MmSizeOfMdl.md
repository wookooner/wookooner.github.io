---
title: "MmSizeOfMdl"
ko: "MDL 할당 크기 반환"
kind: function
summary: "MmSizeOfMdl 루틴은 지정한 주소 범위를 설명하는 MDL에 할당해야 할 바이트 수를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[MmInitializeMdl]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmsizeofmdl"
---

## 공식 설명

> The MmSizeOfMdl routine returns the number of bytes to allocate for an MDL describing a given address range.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Base` | in | Pointer to the base virtual address for the range. |  |
| `Length` | in | Supplies the size, in bytes, of the range. |  |

## 반환값

MmSizeOfMdl returns the number of bytes required to contain the MDL.

## 출처

- Microsoft Learn: [MmSizeOfMdl](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmsizeofmdl)
