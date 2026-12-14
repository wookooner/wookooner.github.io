---
title: "ExAllocatePoolWithQuotaTag"
ko: "풀 할당(할당량, 태그)"
kind: function
summary: "ExAllocatePoolWithQuotaTag 루틴은 풀 메모리를 할당하며 현재 프로세스에 할당량을 부과한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExAllocatePoolWithTag]]", "[[ExFreePool]]", "[[ExFreePoolWithTag]]", "[[ExAllocatePool2]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolwithquotatag"
---

## 공식 설명

> The ExAllocatePoolWithQuotaTag routine allocates pool memory, charging the quota against the current process.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PoolType` | in | Specifies the type of pool memory to allocate. |  |
| `NumberOfBytes` | in | Specifies the number of bytes to allocate. |  |
| `Tag` | in | Specifies the pool tag for the allocated memory. | [[ExAllocatePoolWithTag]] |

## 반환값

ExAllocatePoolWithQuotaTag returns a pointer to the allocated pool.

## 출처

- Microsoft Learn: [ExAllocatePoolWithQuotaTag](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolwithquotatag)
