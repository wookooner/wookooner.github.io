---
title: "OB_CALLBACK_REGISTRATION"
ko: "객체 콜백 등록 구조체"
kind: struct
summary: "OB_CALLBACK_REGISTRATION 구조체는 ObRegisterCallbacks 루틴이 ObjectPreCallback 및 ObjectPostCallback 콜백 루틴을 등록할 때의 매개변수를 지정한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Object Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_callback_registration"
---

## 공식 설명

> The OB_CALLBACK_REGISTRATION structure specifies the parameters when the ObRegisterCallbacks routine registers ObjectPreCallback and ObjectPostCallback callback routines.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available starting with Windows Server 2008. |

## 필드

- [[OB_CALLBACK_REGISTRATION.Version|Version]] — 콜백 등록 버전
- [[OB_CALLBACK_REGISTRATION.OperationRegistrationCount|OperationRegistrationCount]] — OperationRegistration 항목 수
- [[OB_CALLBACK_REGISTRATION.Altitude|Altitude]] — 드라이버 altitude
- [[OB_CALLBACK_REGISTRATION.RegistrationContext|RegistrationContext]] — 등록 컨텍스트
- [[OB_CALLBACK_REGISTRATION.OperationRegistration|OperationRegistration]] — 작업 등록 배열

## 출처

- Microsoft Learn: [OB_CALLBACK_REGISTRATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_callback_registration)
