---
title: "IO_RESOURCE_LIST"
ko: "I/O 리소스 목록"
kind: struct
summary: "_IO_RESOURCE_LIST 구조체(wdm.h)는 장치가 사용할 수 있는 여러 유형의 원시 하드웨어 리소스 범위를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_resource_list"
---

## 공식 설명

> The _IO_RESOURCE_LIST structure (wdm.h) describes a range of raw hardware resources, of various types, that can be used by a device.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[IO_RESOURCE_LIST.Version|Version]] — 구조체 버전
- [[IO_RESOURCE_LIST.Revision|Revision]] — 구조체 개정
- [[IO_RESOURCE_LIST.Count|Count]] — Descriptors 요소 수
- [[IO_RESOURCE_LIST.Descriptors|Descriptors]] — 리소스 설명자 배열

## 출처

- Microsoft Learn: [IO_RESOURCE_LIST](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_resource_list)
