---
title: "PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR"
ko: "물리 카운터 리소스 설명자"
kind: struct
summary: "PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR 구조체는 플랫폼에서 사용할 수 있는 카운터 리소스를 설명한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Memory Manager]]"
related: ["[[PHYSICAL_COUNTER_RESOURCE_LIST]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_physical_counter_resource_descriptor"
---

## 공식 설명

> The PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR structure describes the counter resources available on the platform.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Supported in Windows 7 and later versions of Windows. |

## 필드

- [[PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR.Type|Type]] — 카운터 리소스 유형
- [[PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR.Flags|Flags]] — 플래그
- [[PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR.u|u]] — 카운터 리소스 공용체
- [[PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR.u.CounterIndex|u.CounterIndex]] — 물리 카운터 인덱스
- [[PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR.u.Range.Begin|u.Range.Begin]] — 범위 시작 인덱스
- [[PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR.u.Range.End|u.Range.End]] — 범위 끝 인덱스
- [[PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR.u.Range|u.Range]] — 카운터 인덱스 범위
- [[PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR.u.OverflowHandler|u.OverflowHandler]] — 오버플로 핸들러 루틴
- [[PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR.u.EventBufferConfiguration|u.EventBufferConfiguration]] — 이벤트 버퍼 구성
- [[PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR.u.IdentificationTag|u.IdentificationTag]] — 식별 태그

## 출처

- Microsoft Learn: [PHYSICAL_COUNTER_RESOURCE_DESCRIPTOR](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_physical_counter_resource_descriptor)
