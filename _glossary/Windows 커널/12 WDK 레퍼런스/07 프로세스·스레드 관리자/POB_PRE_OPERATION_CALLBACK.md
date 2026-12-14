---
title: "POB_PRE_OPERATION_CALLBACK"
ko: "객체 작업 전 콜백"
kind: function
summary: "ObjectPreCallback 루틴은 프로세스 또는 스레드 핸들 작업이 발생할 때 운영 체제가 호출한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-pob_pre_operation_callback"
---

## 공식 설명

> The ObjectPreCallback routine is called by the operating system when a process or thread handle operation occurs.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at PASSIVE_LEVEL (see Remarks section). |
| 최소 지원 | Available starting with Windows Server 2008. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `RegistrationContext` | in | The context that the driver specifies as the CallBackRegistration->RegistrationContext parameter of the ObRegisterCallbacks routine. |  |
| `OperationInformation` | in | A pointer to an OB_PRE_OPERATION_INFORMATION structure that specifies the parameters of the handle operation. |  |

## 반환값

ObjectPreCallback returns an OB_PREOP_CALLBACK_STATUS value.

## 출처

- Microsoft Learn: [POB_PRE_OPERATION_CALLBACK](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-pob_pre_operation_callback)
