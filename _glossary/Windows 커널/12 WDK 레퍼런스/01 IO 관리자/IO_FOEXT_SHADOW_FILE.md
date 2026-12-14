---
title: "IO_FOEXT_SHADOW_FILE"
ko: "섀도 파일 구조체"
kind: struct
summary: "이 항목은 IO_FOEXT_SHADOW_FILE 구조체를 설명한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-io_foext_shadow_file"
---

## 공식 설명

> This topic describes the IO_FOEXT_SHADOW_FILE structure.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 11, version 22H2 |

## 필드

- [[IO_FOEXT_SHADOW_FILE.BackingFileObject|BackingFileObject]] — 백업 파일 객체
- [[IO_FOEXT_SHADOW_FILE.BackingFltInstance|BackingFltInstance]] — 백업 필터 인스턴스

## 출처

- Microsoft Learn: [IO_FOEXT_SHADOW_FILE](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-io_foext_shadow_file)
