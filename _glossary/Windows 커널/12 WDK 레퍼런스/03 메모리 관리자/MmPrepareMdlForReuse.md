---
title: "MmPrepareMdlForReuse"
ko: "MDL 재사용 준비"
kind: function
summary: "MmPrepareMdlForReuse에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[IoBuildPartialMdl]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmpreparemdlforreuse"
---

## 공식 설명

> Learn more about: MmPrepareMdlForReuse

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MDL` | in | A pointer to a partial MDL that is to be prepared for reuse. |  |

## 출처

- Microsoft Learn: [MmPrepareMdlForReuse](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmpreparemdlforreuse)
