---
title: "OB_OPERATION_REGISTRATION"
ko: "객체 작업 등록 구조체"
kind: struct
summary: "OB_OPERATION_REGISTRATION 구조체는 ObjectPreCallback 및 ObjectPostCallback 콜백 루틴과 해당 루틴이 호출되는 작업 유형을 지정한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Object Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_operation_registration"
---

## 공식 설명

> The OB_OPERATION_REGISTRATION structure specifies ObjectPreCallback and ObjectPostCallback callback routines and the types of operations that the routines are called for.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available starting with Windows Server 2008. |

## 필드

- [[OB_OPERATION_REGISTRATION.ObjectType|ObjectType]] — 콜백 유발 객체 유형
- [[OB_OPERATION_REGISTRATION.Operations|Operations]] — 작업 유형 플래그
- [[OB_OPERATION_REGISTRATION.PreOperation|PreOperation]] — ObjectPreCallback 포인터
- [[OB_OPERATION_REGISTRATION.PostOperation|PostOperation]] — ObjectPostCallback 포인터

## 출처

- Microsoft Learn: [OB_OPERATION_REGISTRATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_operation_registration)
