---
title: "KeQueryMaximumProcessorCount"
ko: "최대 프로세서 수 반환"
kind: function
summary: "KeQueryMaximumProcessorCount 루틴이 최대 프로세서 수를 반환하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerymaximumprocessorcount"
---

## 공식 설명

> Learn how the KeQueryMaximumProcessorCount routine returns the maximum number of processors.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 반환값

KeQueryMaximumProcessorCount returns the maximum number of processors as a ULONG value.

## 출처

- Microsoft Learn: [KeQueryMaximumProcessorCount](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerymaximumprocessorcount)
