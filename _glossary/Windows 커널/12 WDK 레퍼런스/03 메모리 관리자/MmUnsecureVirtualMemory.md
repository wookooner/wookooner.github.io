---
title: "MmUnsecureVirtualMemory"
ko: "메모리 범위 보호 해제"
kind: function
summary: "MmUnsecureVirtualMemory 루틴은 MmSecureVirtualMemory 루틴으로 보호된 메모리 주소 범위의 보호를 해제한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmunsecurevirtualmemory"
---

## 공식 설명

> The MmUnsecureVirtualMemory routine unsecures a memory address range secured by the MmSecureVirtualMemory routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 2000 and later versions of Windows. This routine is not available in Windows 98/Me. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecureHandle` | in | Specifies the value returned by MmSecureVirtualMemory for the memory address range. |  |

## 출처

- Microsoft Learn: [MmUnsecureVirtualMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmunsecurevirtualmemory)
