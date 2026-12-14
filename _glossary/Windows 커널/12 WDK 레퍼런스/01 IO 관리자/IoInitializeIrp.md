---
title: "IoInitializeIrp"
ko: "IRP 초기화"
kind: function
summary: "IoInitializeIrp 루틴은 호출자가 할당한 IRP를 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinitializeirp"
---

## 공식 설명

> The IoInitializeIrp routine initializes a given IRP that was allocated by the caller.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in, out | Pointer to the IRP to be initialized. |  |
| `PacketSize` | in | Specifies the size in bytes of the IRP. |  |
| `StackSize` | in | Specifies the number of stack locations in the IRP. |  |

## 출처

- Microsoft Learn: [IoInitializeIrp](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioinitializeirp)
