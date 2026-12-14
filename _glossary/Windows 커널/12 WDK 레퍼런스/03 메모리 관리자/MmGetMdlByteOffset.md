---
title: "MmGetMdlByteOffset"
ko: "MDL 버퍼 바이트 오프셋 반환"
kind: function
summary: "MmGetMdlByteOffset 매크로는 지정한 MDL이 설명하는 버퍼의 첫 페이지 내 바이트 오프셋을 반환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmgetmdlbyteoffset"
---

## 공식 설명

> The **MmGetMdlByteOffset** macro returns the byte offset within the initial page of the buffer described by the given MDL.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks) |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mdl` | in | Pointer to an MDL. |  |

## 출처

- Microsoft Learn: [MmGetMdlByteOffset](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmgetmdlbyteoffset)
