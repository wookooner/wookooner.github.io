---
title: "RTL_AVL_TABLE"
ko: "AVL 테이블 구조체"
kind: struct
aliases: ["PRTL_AVL_TABLE"]
summary: "RTL_AVL_TABLE 구조체는 AVL(Adelson-Velsky/Landis) 트리에 대한 파일 시스템 전용 데이터를 담는다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_rtl_avl_table"
---

## 공식 설명

> The RTL_AVL_TABLE structure contains file system-specific data for an Adelson-Velsky/Landis (AVL) tree.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | This structure is available on Windows XP and later. |

## 필드

- [[RTL_AVL_TABLE.BalancedRoot|BalancedRoot]] — 시스템 예약
- [[RTL_AVL_TABLE.OrderedPointer|OrderedPointer]] — 시스템 예약
- [[RTL_AVL_TABLE.WhichOrderedElement|WhichOrderedElement]] — 시스템 예약
- [[RTL_AVL_TABLE.NumberGenericTableElements|NumberGenericTableElements]] — 시스템 예약
- [[RTL_AVL_TABLE.DepthOfTree|DepthOfTree]] — 시스템 예약
- [[RTL_AVL_TABLE.RestartKey|RestartKey]] — 시스템 예약
- [[RTL_AVL_TABLE.DeleteCount|DeleteCount]] — 시스템 예약
- [[RTL_AVL_TABLE.CompareRoutine|CompareRoutine]] — 시스템 예약
- [[RTL_AVL_TABLE.AllocateRoutine|AllocateRoutine]] — 시스템 예약
- [[RTL_AVL_TABLE.FreeRoutine|FreeRoutine]] — 시스템 예약
- [[RTL_AVL_TABLE.TableContext|TableContext]] — 시스템 예약

## 출처

- Microsoft Learn: [RTL_AVL_TABLE](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_rtl_avl_table)
