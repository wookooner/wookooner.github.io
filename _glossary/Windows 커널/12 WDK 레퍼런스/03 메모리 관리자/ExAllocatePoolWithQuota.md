---
title: "ExAllocatePoolWithQuota"
ko: "풀 할당(할당량, 사용 중단)"
kind: function
summary: "더 이상 사용되지 않으며 대신 ExAllocatePoolWithQuotaTag를 사용해야 한다. ExAllocatePoolWithQuota는 풀 메모리를 할당하며 기존 드라이버 바이너리를 위해서만 내보내진다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExAllocatePoolWithQuotaTag]]", "[[ExAllocatePoolWithTag]]", "[[ExFreePool]]", "[[ExAllocatePool2]]", "[[ExAllocatePoolQuotaZero]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolwithquota"
---

## 공식 설명

> Obsolete. Use ExAllocatePoolWithQuotaTag instead. ExAllocatePoolWithQuota allocates pool memory. It is exported only for existing driver binaries.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Obsolete. This routine is exported only for existing driver binaries. Use ExAllocatePoolWithQuotaTag instead. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PoolType` | in | Specifies the type of pool memory to allocate. |  |
| `NumberOfBytes` | in | Specifies the number of bytes to allocate. |  |

## 반환값

ExAllocatePoolWithQuota returns a pointer to the allocated pool.

## 출처

- Microsoft Learn: [ExAllocatePoolWithQuota](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolwithquota)
