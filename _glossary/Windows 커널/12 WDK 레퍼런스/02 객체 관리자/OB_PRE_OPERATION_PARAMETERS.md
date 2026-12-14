---
title: "OB_PRE_OPERATION_PARAMETERS"
ko: "작업 전 매개변수"
kind: struct
summary: "OB_PRE_OPERATION_PARAMETERS 공용체는 ObjectPreCallback 루틴에 대한 작업별 매개변수를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Object Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_pre_operation_parameters"
---

## 공식 설명

> The OB_PRE_OPERATION_PARAMETERS union describes the operation-specific parameters for an ObjectPreCallback routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available in Windows Server 2008 and later versions of the Windows operating system. |

## 필드

- [[OB_PRE_OPERATION_PARAMETERS.CreateHandleInformation|CreateHandleInformation]] — 핸들 열기 정보
- [[OB_PRE_OPERATION_PARAMETERS.DuplicateHandleInformation|DuplicateHandleInformation]] — 핸들 복제 정보

## 출처

- Microsoft Learn: [OB_PRE_OPERATION_PARAMETERS](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_pre_operation_parameters)
