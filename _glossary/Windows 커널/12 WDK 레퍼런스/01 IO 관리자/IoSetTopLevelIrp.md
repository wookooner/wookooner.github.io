---
title: "IoSetTopLevelIrp"
ko: "TopLevelIrp 값 설정"
kind: function
summary: "wdm.h의 IoSetTopLevelIrp 루틴은 현재 스레드의 TopLevelIrp 필드 값을 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosettoplevelirp"
---

## 공식 설명

> The IoSetTopLevelIrp routine in wdm.h sets the value of the TopLevelIrp field of the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in, optional | I/O request packet (IRP) pointer to be stored in the TopLevelIrp field of the current thread. |  |

## 출처

- Microsoft Learn: [IoSetTopLevelIrp](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosettoplevelirp)
