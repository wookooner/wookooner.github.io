---
title: "RtlIsStateSeparationEnabled"
ko: "상태 분리 활성 여부 확인"
kind: function
summary: "현재 컨텍스트의 SKU가 다중 세션을 지원하는지 확인한다."
defined_in: "ntddk.h · NtosKrnl.exe (kernel mode)"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlisstateseparationenabled"
---

## 공식 설명

> Checks if the SKU for the current context supports multiple sessions.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe (kernel mode) |
| 최소 지원 | Windows 10, version 1709 |

## 반환값

TRUE indicates state separation enabled and FALSE otherwise.

## 출처

- Microsoft Learn: [RtlIsStateSeparationEnabled](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-rtlisstateseparationenabled)
