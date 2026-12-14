---
title: "MmSecureVirtualMemoryEx"
ko: "사용자 메모리 범위 보호(확장)"
kind: function
summary: "이 루틴은 요청한 주소 범위를 프로브하고, 지정한 주소 범위의 보호가 더 제한적으로 변경되거나 삭제되지 않도록 보호한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Memory Manager]]"
related: ["[[MmSecureVirtualMemory]]", "[[MmUnsecureVirtualMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmsecurevirtualmemoryex"
---

## 공식 설명

> This routine probes the requested address range and protects the specified address range from having its protection made more restrictive and being deleted.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | APC_LEVEL |
| 최소 지원 | Windows 10, version 1809 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Address` |  |  |  |
| `Size` |  |  |  |
| `ProbeMode` |  | \|ProbeMode\|Meaning\| \|--- \|--- \| \|PAGE_READWRITE\|Protection cannot be changed to PAGE_NOACCESS or PAGE_READONLY. |  |
| `Flags` |  | \|Flag\|Description\| \|--- \|--- \| \|MM_SECURE_EXCLUSIVE\|Securing only succeeds if there are no other secures already pinned anywhere onto the VAD in question.\| \|MM_SECURE_NO_CHANGE\|Once applied, no protection changes are… |  |

## 반환값

Returns a value resembling a handle to be used only to unsecure the range.

## 출처

- Microsoft Learn: [MmSecureVirtualMemoryEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmsecurevirtualmemoryex)
