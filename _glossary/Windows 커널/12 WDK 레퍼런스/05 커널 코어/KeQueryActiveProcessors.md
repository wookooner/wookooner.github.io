---
title: "KeQueryActiveProcessors"
ko: "활성 프로세서 비트마스크 반환"
kind: function
summary: "KeQueryActiveProcessors 루틴이 현재 활성 프로세서의 비트마스크를 반환하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryactiveprocessors"
---

## 공식 설명

> Learn how the KeQueryActiveProcessors routine returns a bitmask of the currently active processors.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 반환값

KeQueryActiveProcessors returns a KAFFINITY value that represents the set of currently active processors.

## 출처

- Microsoft Learn: [KeQueryActiveProcessors](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryactiveprocessors)
