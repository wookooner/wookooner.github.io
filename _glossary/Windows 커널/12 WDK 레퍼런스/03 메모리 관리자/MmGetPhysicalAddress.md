---
title: "MmGetPhysicalAddress"
ko: "물리 주소 조회"
kind: function
summary: "MmGetPhysicalAddress 루틴은 유효한 비페이지 가상 주소에 해당하는 물리 주소를 반환한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmgetphysicaladdress"
---

## 공식 설명

> The MmGetPhysicalAddress routine returns the physical address corresponding to a valid nonpaged virtual address.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BaseAddress` | in | Pointer to the virtual address for which to return the physical address. |  |

## 반환값

MmGetPhysicalAddress returns the physical address that corresponds to the given virtual address.

## 출처

- Microsoft Learn: [MmGetPhysicalAddress](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmgetphysicaladdress)
