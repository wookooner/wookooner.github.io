---
title: "OB_POST_OPERATION_INFORMATION"
ko: "작업 후 정보"
kind: struct
summary: "OB_POST_OPERATION_INFORMATION 구조체는 프로세스 또는 스레드 핸들 작업에 대한 정보를 ObjectPostCallback 루틴에 제공한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Object Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_post_operation_information"
---

## 공식 설명

> The OB_POST_OPERATION_INFORMATION structure provides information about a process or thread handle operation to an ObjectPostCallback routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available in Windows Server 2008 and later versions of the Windows operating system. |

## 필드

- [[OB_POST_OPERATION_INFORMATION.Operation|Operation]] — 핸들 작업 유형
- [[OB_POST_OPERATION_INFORMATION.Flags|Flags]] — 예약됨
- [[OB_POST_OPERATION_INFORMATION.KernelHandle|KernelHandle]] — 커널 핸들 여부
- [[OB_POST_OPERATION_INFORMATION.Reserved|Reserved]] — 시스템 예약
- [[OB_POST_OPERATION_INFORMATION.Object|Object]] — 대상 프로세스/스레드 객체
- [[OB_POST_OPERATION_INFORMATION.ObjectType|ObjectType]] — 객체 유형
- [[OB_POST_OPERATION_INFORMATION.CallContext|CallContext]] — 드라이버 호출 컨텍스트
- [[OB_POST_OPERATION_INFORMATION.ReturnStatus|ReturnStatus]] — 핸들 작업 반환 상태
- [[OB_POST_OPERATION_INFORMATION.Parameters|Parameters]] — 작업별 매개변수

## 출처

- Microsoft Learn: [OB_POST_OPERATION_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_post_operation_information)
