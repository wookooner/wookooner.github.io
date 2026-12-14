---
title: "KeQueryLogicalProcessorRelationship"
ko: "논리 프로세서 관계 정보 조회"
kind: function
summary: "KeQueryLogicalProcessorRelationship 루틴은 멀티프로세서 시스템에서 하나 이상의 프로세서가 다른 프로세서와 맺는 관계에 대한 정보를 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeQueryNodeActiveAffinity]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerylogicalprocessorrelationship"
---

## 공식 설명

> The KeQueryLogicalProcessorRelationship routine gets information about the relationships of one or more processors to the other processors in a multiprocessor system.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcessorNumber` | in, optional | A pointer to a PROCESSOR_NUMBER structure that identifies the logical processor for which the caller requests relationship information. |  |
| `RelationshipType` | in | Specifies the type of relationship information that is requested by the caller. | [[KeQueryNodeActiveAffinity]] |
| `Information` | out, optional | A pointer to a caller-allocated buffer into which the routine writes an array of one or more SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX structures that contain the information requested by the caller. |  |
| `Length` | in, out | A pointer to a location that contains the size, in bytes, of the buffer that is pointed to by *Information*. |  |

## 반환값

KeQueryLogicalProcessorRelationship returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [KeQueryLogicalProcessorRelationship](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerylogicalprocessorrelationship)
