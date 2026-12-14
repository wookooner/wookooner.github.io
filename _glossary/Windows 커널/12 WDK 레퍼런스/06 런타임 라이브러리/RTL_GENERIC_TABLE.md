---
title: "RTL_GENERIC_TABLE"
ko: "제네릭 테이블 구조체"
kind: struct
aliases: ["PRTL_GENERIC_TABLE"]
summary: "RTL_GENERIC_TABLE 구조체는 splay 트리에 대한 파일 시스템 전용 데이터를 담는다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_rtl_generic_table"
---

## 공식 설명

> The RTL_GENERIC_TABLE structure contains file system-specific data for a splay tree.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | This structure is available on Windows 2000 and later. |

## 필드

- [[RTL_GENERIC_TABLE.TableRoot|TableRoot]] — 시스템 예약
- [[RTL_GENERIC_TABLE.InsertOrderList|InsertOrderList]] — 시스템 예약
- [[RTL_GENERIC_TABLE.OrderedPointer|OrderedPointer]] — 시스템 예약
- [[RTL_GENERIC_TABLE.WhichOrderedElement|WhichOrderedElement]] — 시스템 예약
- [[RTL_GENERIC_TABLE.NumberGenericTableElements|NumberGenericTableElements]] — 시스템 예약
- [[RTL_GENERIC_TABLE.CompareRoutine|CompareRoutine]] — 시스템 예약
- [[RTL_GENERIC_TABLE.AllocateRoutine|AllocateRoutine]] — 시스템 예약
- [[RTL_GENERIC_TABLE.FreeRoutine|FreeRoutine]] — 시스템 예약
- [[RTL_GENERIC_TABLE.TableContext|TableContext]] — 시스템 예약

## 출처

- Microsoft Learn: [RTL_GENERIC_TABLE](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_rtl_generic_table)
