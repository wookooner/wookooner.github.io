---
title: "MM_PHYSICAL_ADDRESS_LIST"
ko: "물리 주소 범위 목록"
kind: struct
summary: "MM_PHYSICAL_ADDRESS_LIST 구조체는 물리 주소의 범위를 지정한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_mm_physical_address_list"
---

## 공식 설명

> The MM_PHYSICAL_ADDRESS_LIST structure specifies a range of physical addresses.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[MM_PHYSICAL_ADDRESS_LIST.PhysicalAddress|PhysicalAddress]] — 범위 시작 물리 주소
- [[MM_PHYSICAL_ADDRESS_LIST.NumberOfBytes|NumberOfBytes]] — 범위 바이트 수

## 출처

- Microsoft Learn: [MM_PHYSICAL_ADDRESS_LIST](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_mm_physical_address_list)
