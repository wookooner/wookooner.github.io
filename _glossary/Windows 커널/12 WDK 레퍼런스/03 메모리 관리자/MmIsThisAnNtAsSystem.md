---
title: "MmIsThisAnNtAsSystem"
ko: "NT AS 시스템 여부(사용 중단)"
kind: function
summary: "MmIsThisAnNtAsSystem 루틴은 Windows XP 이상에서 더 이상 사용되지 않으며 대신 RtlGetVersion 또는 RtlVerifyVersionInfo를 사용해야 한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmisthisanntassystem"
---

## 공식 설명

> The MmIsThisAnNtAsSystem routine is obsolete for Windows XP and later versions of Windows. Use RtlGetVersion or RtlVerifyVersionInfo instead.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Obsolete for Windows XP and later versions of Windows. Use RtlGetVersion or RtlVerifyVersionInfo instead. |

## 반환값

If the current platform is a server, MmIsThisAnNtAsSystem returns TRUE.

## 출처

- Microsoft Learn: [MmIsThisAnNtAsSystem](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmisthisanntassystem)
