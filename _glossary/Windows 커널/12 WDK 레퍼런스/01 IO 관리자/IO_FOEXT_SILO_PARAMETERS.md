---
title: "IO_FOEXT_SILO_PARAMETERS"
ko: "사일로 매개변수 구조체"
kind: struct
summary: "이 구조체는 IoGetSiloParameters 루틴이 식별하는 컨테이너 컨텍스트를 설명한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_io_foext_silo_parameters"
---

## 공식 설명

> This structure describes the Container context that's identified by the IoGetSiloParameters routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1607 |

## 필드

- [[IO_FOEXT_SILO_PARAMETERS.Length|Length]] — 구조체 길이
- [[IO_FOEXT_SILO_PARAMETERS.HasHardReference|HasHardReference]]
- [[IO_FOEXT_SILO_PARAMETERS.SpareFlags|SpareFlags]]
- [[IO_FOEXT_SILO_PARAMETERS.Flags|Flags]] — 플래그
- [[IO_FOEXT_SILO_PARAMETERS.SiloContext|SiloContext]] — 컨테이너 컨텍스트

## 출처

- Microsoft Learn: [IO_FOEXT_SILO_PARAMETERS](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_io_foext_silo_parameters)
