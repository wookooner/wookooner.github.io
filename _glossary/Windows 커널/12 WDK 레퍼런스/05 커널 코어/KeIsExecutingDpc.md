---
title: "KeIsExecutingDpc"
ko: "DPC 실행 중 여부 확인"
kind: function
summary: "현재 프로세서에서 DPC가 실행 중인지 확인한다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keisexecutingdpc"
---

## 공식 설명

> Checks whether a DPC is being executed on current processor.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL |
| 최소 지원 | Windows 10, version 1803 |

## 반환값

This function returns a non-zero value if a DPC is currently being executed on the current processor.

## 출처

- Microsoft Learn: [KeIsExecutingDpc](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keisexecutingdpc)
