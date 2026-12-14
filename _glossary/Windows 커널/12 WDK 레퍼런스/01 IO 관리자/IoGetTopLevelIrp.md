---
title: "IoGetTopLevelIrp"
ko: "TopLevelIrp 값 조회"
kind: function
summary: "wdm.h의 IoGetTopLevelIrp 루틴은 현재 스레드의 TopLevelIrp 필드 값을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogettoplevelirp"
---

## 공식 설명

> The IoGetTopLevelIrp routine in wdm.h returns the value of the TopLevelIrp field of the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 반환값

IoGetTopLevelIrp returns the value of the TopLevelIrp field of the current thread.

## 출처

- Microsoft Learn: [IoGetTopLevelIrp](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogettoplevelirp)
