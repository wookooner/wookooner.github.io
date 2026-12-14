---
title: "IO_STATUS_BLOCK64"
ko: "64비트 I/O 상태 블록"
kind: struct
summary: "IO_STATUS_BLOCK64 구조체이다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-io_status_block64"
---

## 공식 설명

> The IO_STATUS_BLOCK64 structure...

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[IO_STATUS_BLOCK64.DUMMYUNIONNAME|DUMMYUNIONNAME]]
- [[IO_STATUS_BLOCK64.DUMMYUNIONNAME.Status|DUMMYUNIONNAME.Status]] — 상태
- [[IO_STATUS_BLOCK64.DUMMYUNIONNAME.Pointer|DUMMYUNIONNAME.Pointer]] — 포인터
- [[IO_STATUS_BLOCK64.Information|Information]] — 정보

## 출처

- Microsoft Learn: [IO_STATUS_BLOCK64](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-io_status_block64)
