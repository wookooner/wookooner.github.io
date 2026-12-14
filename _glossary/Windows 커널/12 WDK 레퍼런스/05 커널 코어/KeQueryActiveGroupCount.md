---
title: "KeQueryActiveGroupCount"
ko: "활성 프로세서 그룹 수 반환"
kind: function
summary: "KeQueryActiveGroupCount 루틴이 멀티프로세서 시스템의 활성 프로세서 그룹 수를 반환하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryactivegroupcount"
---

## 공식 설명

> Learn how the KeQueryActiveGroupCount routine returns the number of active processor groups in a multiprocessor system.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 7. |

## 반환값

KeQueryActiveGroupCount returns a count of the active groups.

## 출처

- Microsoft Learn: [KeQueryActiveGroupCount](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryactivegroupcount)
