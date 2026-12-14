---
title: "PsAllocSiloContextSlot"
ko: "Silo 컨텍스트 슬롯 할당"
kind: function
summary: "이 루틴은 모든 silo에서 객체를 삽입, 조회, 삭제하는 데 사용할 수 있는 슬롯을 할당한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psallocsilocontextslot"
---

## 공식 설명

> This routine allocates a slot that can be used to insert, retrieve, and delete an object in all silos.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Reserved` | in | This parameter is reserved for future use and must be set to zero. |  |
| `ReturnedContextSlot` | out | A pointer to a caller-allocated variable that receives the newly allocated slot index. |  |

## 반환값

The following NT status codes are returned. | Return code | Description | |--|--| | STATUS_INSUFFICIENT_RESOURCES | There are no more slots available in the system.

## 출처

- Microsoft Learn: [PsAllocSiloContextSlot](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psallocsilocontextslot)
