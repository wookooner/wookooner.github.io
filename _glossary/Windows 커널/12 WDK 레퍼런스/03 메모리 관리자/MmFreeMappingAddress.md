---
title: "MmFreeMappingAddress"
ko: "예약된 가상 주소 범위 해제"
kind: function
summary: "MmFreeMappingAddress 루틴은 MmAllocateMappingAddress 루틴이 예약한 가상 메모리 범위를 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmfreemappingaddress"
---

## 공식 설명

> The MmFreeMappingAddress routine frees a range of virtual memory reserved by the MmAllocateMappingAddress routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BaseAddress` | in | Pointer to the beginning of the reserved memory buffer to free. |  |
| `PoolTag` | in | Specifies the pool tag for the reserved memory buffer. |  |

## 출처

- Microsoft Learn: [MmFreeMappingAddress](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmfreemappingaddress)
