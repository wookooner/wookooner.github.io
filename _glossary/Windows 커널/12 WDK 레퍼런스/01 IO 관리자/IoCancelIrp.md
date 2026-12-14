---
title: "IoCancelIrp"
ko: "IRP 취소"
kind: function
summary: "IoCancelIrp 루틴은 지정한 IRP의 취소 비트를 설정하고, 취소 루틴이 있으면 해당 IRP의 취소 루틴을 호출한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocancelirp"
---

## 공식 설명

> The IoCancelIrp routine sets the cancel bit in a given IRP and calls the cancel routine for the IRP if there is one.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | A pointer to the IRP to be canceled. |  |

## 반환값

IoCancelIrp returns TRUE if the IRP had a cancel routine and this routine was called.

## 출처

- Microsoft Learn: [IoCancelIrp](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocancelirp)
