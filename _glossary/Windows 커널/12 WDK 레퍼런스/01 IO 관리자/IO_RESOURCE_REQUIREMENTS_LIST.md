---
title: "IO_RESOURCE_REQUIREMENTS_LIST"
ko: "I/O 리소스 요구 목록"
kind: struct
summary: "_IO_RESOURCE_REQUIREMENTS_LIST 구조체(wdm.h)는 장치가 사용하는 원시 리소스 유형을 나타내는 리소스 구성 집합들을 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IO_RESOURCE_DESCRIPTOR]]", "[[IO_RESOURCE_LIST]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_resource_requirements_list"
---

## 공식 설명

> The _IO_RESOURCE_REQUIREMENTS_LIST structure (wdm.h) describes sets of resource configurations representing  raw resource types used by a device.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[IO_RESOURCE_REQUIREMENTS_LIST.ListSize|ListSize]] — 목록 전체 크기
- [[IO_RESOURCE_REQUIREMENTS_LIST.InterfaceType|InterfaceType]] — 인터페이스 유형
- [[IO_RESOURCE_REQUIREMENTS_LIST.BusNumber|BusNumber]] — 버스 번호
- [[IO_RESOURCE_REQUIREMENTS_LIST.SlotNumber|SlotNumber]] — 슬롯 번호
- [[IO_RESOURCE_REQUIREMENTS_LIST.Reserved|Reserved]] — 예약됨
- [[IO_RESOURCE_REQUIREMENTS_LIST.AlternativeLists|AlternativeLists]] — 대체 목록 수
- [[IO_RESOURCE_REQUIREMENTS_LIST.List|List]] — 첫 대체 목록

## 출처

- Microsoft Learn: [IO_RESOURCE_REQUIREMENTS_LIST](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_resource_requirements_list)
