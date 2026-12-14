---
title: "IoReuseIrp"
ko: "IRP 재사용"
kind: function
summary: "IoReuseIrp 루틴은 IRP를 재사용할 수 있도록 다시 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreuseirp"
---

## 공식 설명

> The IoReuseIrp routine reinitializes an IRP so that it can be reused.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in, out | Pointer to the IRP to be reinitialized for reuse. |  |
| `Iostatus` | in | Specifies the NTSTATUS value to be set in the IRP after it is reinitialized. |  |

## 출처

- Microsoft Learn: [IoReuseIrp](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioreuseirp)
