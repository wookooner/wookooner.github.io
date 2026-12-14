---
title: "PsGetPermanentSiloContext"
ko: "영구 Silo 컨텍스트 조회"
kind: function
summary: "이 루틴은 참조 횟수를 증가시키지 않고 Silo에 삽입된 객체를 가져온다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetpermanentsilocontext"
---

## 공식 설명

> This routine retrieves an object that was inserted in the Silo without incrementing the reference count.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Silo` | in | The silo in which the object was inserted. |  |
| `ContextSlot` | in | The read-only slot that was previously allocated byPsAllocSiloContextSlot and made read-only by PsMakeSiloContextPermanent. |  |
| `ReturnedSiloContext` |  |  |  |

## 반환값

The following NT status codes are returned.

## 출처

- Microsoft Learn: [PsGetPermanentSiloContext](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetpermanentsilocontext)
