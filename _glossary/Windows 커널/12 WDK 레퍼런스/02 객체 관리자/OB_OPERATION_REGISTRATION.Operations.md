---
title: "OB_OPERATION_REGISTRATION.Operations"
ko: "작업 유형 플래그"
kind: field
summary: "다음 플래그를 하나 이상 지정한다. OB_OPERATION_HANDLE_CREATE는 새 프로세스, 스레드 또는 데스크톱 핸들이 열렸거나 열릴 것임을, OB_OPERATION_HANDLE_DUPLICATE는 프로세스, 스레드 또는 데스크톱 핸들이 복제되었거나 복제될 것임을 나타낸다."
defined_in: "OB_OPERATION_REGISTRATION의 필드 (wdm.h)"
related: ["[[OB_OPERATION_REGISTRATION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_operation_registration"
---

## 공식 설명

> Specify one or more of the following flags: #### OB_OPERATION_HANDLE_CREATE A new process, thread, or desktop handle was or will be opened. #### OB_OPERATION_HANDLE_DUPLICATE A process, thread, or desktop handle was or will be duplicated.

- 소속: [[OB_OPERATION_REGISTRATION]] (`wdm.h`)

## 출처

- Microsoft Learn: [OB_OPERATION_REGISTRATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_operation_registration)
