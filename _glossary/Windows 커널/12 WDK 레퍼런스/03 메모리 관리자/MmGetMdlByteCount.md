---
title: "MmGetMdlByteCount"
ko: "MDL 버퍼 길이 반환"
kind: function
summary: "MmGetMdlByteCount 매크로는 지정한 MDL이 설명하는 버퍼의 길이를 바이트 단위로 반환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[MDL]]", "[[MmGetMdlByteOffset]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmgetmdlbytecount"
---

## 공식 설명

> The MmGetMdlByteCount macro returns the length, in bytes, of the buffer described by the specified MDL.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mdl` |  |  |  |

## 반환값

MmGetMdlByteCount returns the length, in bytes, of the buffer described by Mdl.

## 출처

- Microsoft Learn: [MmGetMdlByteCount](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmgetmdlbytecount)
