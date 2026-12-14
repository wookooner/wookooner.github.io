---
title: "PsFreeSiloContextSlot"
ko: "Silo 컨텍스트 슬롯 해제"
kind: function
summary: "이 루틴은 지정한 슬롯을 해제하여 시스템에서 사용 가능하게 하며, PsAllocSiloContextSlot 루틴의 효과를 되돌린다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
related: ["[[PsAllocSiloContextSlot]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psfreesilocontextslot"
---

## 공식 설명

> This routine frees the specified slot and makes it available in the system. It undoes the effects of the PsAllocSiloContextSlot routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ContextSlot` | in | A slot allocated by the PsAllocSiloContextSlot routine. > [!WARNING] > Setting this parameter to a slot that is still in use causes the system to execute bug check. | [[PsAllocSiloContextSlot]] |

## 반환값

The following NT status codes are returned: | Return code | Description | |---|---| | STATUS_INVALID_PARAMETER | The slot is not allocated in the system.

## 출처

- Microsoft Learn: [PsFreeSiloContextSlot](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psfreesilocontextslot)
