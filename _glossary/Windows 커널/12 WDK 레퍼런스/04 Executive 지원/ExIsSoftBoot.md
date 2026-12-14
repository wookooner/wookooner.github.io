---
title: "ExIsSoftBoot"
ko: "소프트 재시작 여부"
kind: function
summary: "시스템이 소프트 재시작을 거쳤는지 확인한다."
defined_in: "wdm.h · NtosKrnl.exe (kernel mode)"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exissoftboot"
---

## 공식 설명

> Determines whether the system has gone through a soft restart.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode) |
| 최소 지원 | Windows 10, version 1709 |

## 반환값

TRUE indicates a soft restart; FALSE otherwise.

## 출처

- Microsoft Learn: [ExIsSoftBoot](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exissoftboot)
