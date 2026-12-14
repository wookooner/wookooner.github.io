---
title: "PsChargePoolQuota"
ko: "풀 할당량 청구"
kind: function
summary: "PsChargePoolQuota 함수에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[Process Manager]]"
related: ["[[PsReturnPoolQuota]]", "[[POOL_TYPE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-pschargepoolquota"
---

## 공식 설명

> Learn more about the PsChargePoolQuota function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Process` | in | Pointer to the process whose quota is to be charged. |  |
| `PoolType` | in | Type of pool quota to charge, which can be one of the following: * NonPagedPool * PagedPool * NonPagedPoolCacheAligned * PagedPoolCacheAligned The NonPagedPoolMustSucceed and NonPagedPoolCacheAlignedMustS pool types… | [[POOL_TYPE]], [[POOL_TYPE]] |
| `Amount` | in | Number of bytes to charge against the pool quota for this process. |  |

## 출처

- Microsoft Learn: [PsChargePoolQuota](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-pschargepoolquota)
