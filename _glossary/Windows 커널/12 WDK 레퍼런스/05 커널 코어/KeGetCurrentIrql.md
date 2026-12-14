---
title: "KeGetCurrentIrql"
ko: "현재 IRQL 반환"
kind: function
summary: "현재 IRQL을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetcurrentirql"
---

## 공식 설명

> The KeGetCurrentIrql routine returns the current IRQL.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 반환값

KeGetCurrentIrql returns the current IRQL.

## 출처

- Microsoft Learn: [KeGetCurrentIrql](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetcurrentirql)
