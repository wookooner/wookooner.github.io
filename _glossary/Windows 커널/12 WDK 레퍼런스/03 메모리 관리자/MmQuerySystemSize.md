---
title: "MmQuerySystemSize"
ko: "시스템 메모리 양 추정치 반환"
kind: function
summary: "MmQuerySystemSize 루틴은 시스템의 메모리 양에 대한 추정치를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmquerysystemsize"
---

## 공식 설명

> The MmQuerySystemSize routine returns an estimate of the amount of memory in the system.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 반환값

MmQuerySystemSize returns one of MmSmallSystem, MmMediumSystem, or MmLargeSystem.

## 출처

- Microsoft Learn: [MmQuerySystemSize](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmquerysystemsize)
