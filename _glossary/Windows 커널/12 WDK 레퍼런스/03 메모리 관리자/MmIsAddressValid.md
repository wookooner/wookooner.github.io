---
title: "MmIsAddressValid"
ko: "주소 유효성 확인"
kind: function
summary: "MmIsAddressValid 루틴은 지정한 가상 주소에서 읽기 또는 쓰기 작업을 할 때 페이지 폴트가 발생할지 확인한다. 이 함수의 사용은 권장되지 않는다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Memory Manager]]"
related: ["[[MmProbeAndLockPages]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmisaddressvalid"
---

## 공식 설명

> The MmIsAddressValid routine checks whether a page fault will occur for a read or write operation at a given virtual address.Warning  We do not recommend using this function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `VirtualAddress` | in | A pointer to the nonpaged virtual address to check. |  |

## 반환값

If no page fault would occur from reading or writing at the given virtual address, MmIsAddressValid returns TRUE.

## 출처

- Microsoft Learn: [MmIsAddressValid](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmisaddressvalid)
