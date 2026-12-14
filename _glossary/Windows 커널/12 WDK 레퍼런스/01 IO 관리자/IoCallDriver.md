---
title: "IoCallDriver"
ko: "드라이버에 IRP 전송"
kind: function
summary: "지정한 장치 객체에 연결된 드라이버로 IRP를 보낸다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IofCallDriver]]", "[[IoAllocateIrp]]", "[[IoBuildAsynchronousFsdRequest]]", "[[IoBuildDeviceIoControlRequest]]", "[[IoBuildSynchronousFsdRequest]]", "[[IoSetCompletionRoutine]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocalldriver"
---

## 공식 설명

> The IoCallDriver routine sends an IRP to the driver associated with a specified device object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `a` | in | See IofCallDriver. | [[IofCallDriver]] |
| `b` | in, out | See IofCallDriver. | [[IofCallDriver]] |

## 출처

- Microsoft Learn: [IoCallDriver](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocalldriver)
