---
title: "MM_COPY_ADDRESS"
ko: "복사 주소 구조체"
kind: struct
aliases: ["PMM_COPY_ADDRESS"]
summary: "MM_COPY_ADDRESS 구조체는 가상 메모리 주소 또는 물리 메모리 주소를 담는다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_mm_copy_address"
---

## 공식 설명

> The MM_COPY_ADDRESS structure contains either a virtual memory address or a physical memory address.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Supported starting with Windows 8.1. |

## 필드

- [[MM_COPY_ADDRESS.VirtualAddress|VirtualAddress]] — 가상 주소
- [[MM_COPY_ADDRESS.PhysicalAddress|PhysicalAddress]] — 물리 주소

## 출처

- Microsoft Learn: [MM_COPY_ADDRESS](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_mm_copy_address)
