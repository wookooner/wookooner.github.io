---
title: "PsMakeSiloContextPermanent"
ko: "Silo 컨텍스트를 영구로 설정"
kind: function
summary: "이 루틴은 silo 인스턴스의 슬롯을 읽기 전용으로 만들어, 해당 객체의 참조 횟수에 영향을 주지 않고 슬롯의 객체를 가져올 수 있게 한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psmakesilocontextpermanent"
---

## 공식 설명

> This routine makes the slot in a silo instance read-only, allowing the object in the slot to be retrieved without affecting the reference count on that object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Silo` | in | The silo in which the slot resides. |  |
| `ContextSlot` | in | The slot to make read-only. |  |

## 반환값

The following NT status codes are returned.

## 출처

- Microsoft Learn: [PsMakeSiloContextPermanent](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psmakesilocontextpermanent)
