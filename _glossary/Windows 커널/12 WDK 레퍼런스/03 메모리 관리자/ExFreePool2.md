---
title: "ExFreePool2"
ko: "풀 메모리 해제(확장)"
kind: function
summary: "풀 메모리 블록을 해제하며 선택적으로 보안 풀 확장 매개변수를 사용한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
related: ["[[ExFreePool]]", "[[ExFreePoolWithTag]]", "[[ExAllocatePool2]]", "[[ExAllocatePool3]]", "[[ExCreatePool]]", "[[POOL_EXTENDED_PARAMS_SECURE_POOL]]", "[[POOL_EXTENDED_PARAMETER]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exfreepool2"
---

## 공식 설명

> Frees a block of pool memory, optionally using secure pool extended parameters.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `P` | in | Pointer to the start of the allocation to free. | [[ExAllocatePool2]], [[ExAllocatePool3]] |
| `Tag` | in | Pool tag originally supplied when the allocation was made. |  |
| `ExtendedParameters` | in, optional | Pointer to an array of extended parameter descriptors (type POOL_EXTENDED_PARAMETER). | [[POOL_EXTENDED_PARAMETER]] |
| `ExtendedParametersCount` | in | Number of entries in the ExtendedParameters array. |  |

## 출처

- Microsoft Learn: [ExFreePool2](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exfreepool2)
