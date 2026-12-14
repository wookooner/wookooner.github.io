---
title: "ExAllocatePoolQuotaUninitialized"
ko: "풀 할당 할당량 부과(미초기화)"
kind: function
summary: "ExAllocatePoolQuotaUninitialized 루틴은 풀 메모리를 할당하며 현재 프로세스에 할당량을 부과한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExAllocatePoolQuotaZero]]", "[[ExAllocatePoolWithQuotaTag]]", "[[ExAllocatePoolUninitialized]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolquotauninitialized"
---

## 공식 설명

> The ExAllocatePoolQuotaUninitialized routine allocates pool memory, charging the quota against the current process.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Requires WDK for Windows 10, version 2004. Targets Windows 7 and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PoolType` |  | Similarly, you can modify the *PoolType* value by bitwise-ORing this value with the POOL_COLD_ALLOCATION flag (also defined in wdm.h) as a hint to the kernel to allocate the memory from pages that are likely to be… |  |
| `NumberOfBytes` |  |  |  |
| `Tag` |  |  |  |

## 반환값

ExAllocatePoolQuotaUninitialized returns a pointer to the allocated pool.

## 출처

- Microsoft Learn: [ExAllocatePoolQuotaUninitialized](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolquotauninitialized)
