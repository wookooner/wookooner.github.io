---
title: "REG_POST_OPERATION_INFORMATION"
ko: "작업 완료 후 정보"
kind: struct
summary: "REG_POST_OPERATION_INFORMATION 구조체는 RegistryCallback 루틴이 사용할 수 있는, 완료된 레지스트리 작업에 대한 정보를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_post_operation_information"
---

## 공식 설명

> The REG_POST_OPERATION_INFORMATION structure contains information about a completed registry operation that a RegistryCallback routine can use.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available on Microsoft Windows Server 2003 and later versions of the Windows operating system, but some structure members are available only for Windows Vista and later versions. |

## 필드

- [[REG_POST_OPERATION_INFORMATION.Object|Object]] — 키 객체 포인터
- [[REG_POST_OPERATION_INFORMATION.Status|Status]] — 작업 상태
- [[REG_POST_OPERATION_INFORMATION.PreInformation|PreInformation]] — 사전 처리 정보
- [[REG_POST_OPERATION_INFORMATION.ReturnStatus|ReturnStatus]] — 드라이버 반환 상태
- [[REG_POST_OPERATION_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_POST_OPERATION_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_POST_OPERATION_INFORMATION.Reserved|Reserved]] — 예약 멤버

## 출처

- Microsoft Learn: [REG_POST_OPERATION_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_post_operation_information)
