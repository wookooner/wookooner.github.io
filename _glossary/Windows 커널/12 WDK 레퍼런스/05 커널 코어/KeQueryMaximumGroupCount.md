---
title: "KeQueryMaximumGroupCount"
ko: "최대 프로세서 그룹 수 반환"
kind: function
summary: "KeQueryMaximumGroupCount 루틴이 멀티프로세서 시스템의 최대 그룹 수를 반환하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerymaximumgroupcount"
---

## 공식 설명

> Learn how the KeQueryMaximumGroupCount routine returns the maximum number of groups in a multiprocessor system.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 반환값

KeQueryMaximumGroupCount returns the maximum number of groups.

## 출처

- Microsoft Learn: [KeQueryMaximumGroupCount](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerymaximumgroupcount)
