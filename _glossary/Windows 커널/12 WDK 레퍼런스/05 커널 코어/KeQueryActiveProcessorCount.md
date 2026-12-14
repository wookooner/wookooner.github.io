---
title: "KeQueryActiveProcessorCount"
ko: "활성 프로세서 수 반환"
kind: function
summary: "KeQueryActiveProcessorCount 루틴이 현재 활성 프로세서 수를 반환하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryactiveprocessorcount"
---

## 공식 설명

> Learn how the KeQueryActiveProcessorCount routine returns the number of currently active processors.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ActiveProcessors` | out, optional | A pointer to a KAFFINITY-typed variable into which the routine writes a bitmask that represents the set of currently active processors. |  |

## 반환값

KeQueryActiveProcessorCount returns the number of currently active processors.

## 출처

- Microsoft Learn: [KeQueryActiveProcessorCount](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryactiveprocessorcount)
