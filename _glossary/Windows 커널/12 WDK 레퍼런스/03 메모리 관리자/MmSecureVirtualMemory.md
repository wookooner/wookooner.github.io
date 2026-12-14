---
title: "MmSecureVirtualMemory"
ko: "사용자 메모리 범위 보호"
kind: function
summary: "MmSecureVirtualMemory 루틴은 사용자 공간 메모리 주소 범위를 보호하여 해제되지 않고 보호 유형이 더 제한적으로 변경될 수 없게 한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmsecurevirtualmemory"
---

## 공식 설명

> The MmSecureVirtualMemory routine secures a user-space memory address range so that it cannot be freed and its protection type cannot be made more restrictive.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Address` | in | The beginning of the user virtual address range to secure. |  |
| `Size` | in | The size, in bytes, of the virtual address range to secure. |  |
| `ProbeMode` | in | Specifies the most restrictive page protection that is allowed. |  |

## 반환값

On success, MmSecureVirtualMemory returns an opaque pointer value that the driver passes to the MmUnsecureVirtualMemory routine to unsecure the memory address range.

## 출처

- Microsoft Learn: [MmSecureVirtualMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmsecurevirtualmemory)
