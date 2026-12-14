---
title: "ExFreePool"
ko: "풀 메모리 해제"
kind: function
summary: "앞서 할당된 풀 메모리 블록을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExAllocatePool]]", "[[ExAllocatePoolWithQuota]]", "[[ExAllocatePoolWithQuotaTag]]", "[[ExAllocatePoolWithTag]]", "[[ExFreePoolWithTag]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exfreepool"
---

## 공식 설명

> The ExFreePool function (wdm.h) deallocates a specified block of pool memory that was previously allocated.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `P` | in | Specifies the address of the block of pool memory being deallocated. |  |

## 출처

- Microsoft Learn: [ExFreePool](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exfreepool)
