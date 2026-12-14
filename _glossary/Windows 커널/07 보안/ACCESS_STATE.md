---
title: "ACCESS_STATE"
ko: "접근 상태"
kind: struct
aliases: ["_ACCESS_STATE", "PACCESS_STATE", "SeCreateAccessState"]
summary: "객체를 여는 동안 요청한 권한, 이미 허용된 권한, 요청자 정보를 모아 두는 구조체. 이름 조회·파스 루틴·접근 검사에 계속 전달된다."
defined_in: "WDK 헤더 · 공개 구조체"
related: ["[[SECURITY_SUBJECT_CONTEXT]]", "[[ACCESS_MASK]]", "[[ObOpenObjectByName]]", "[[Parse procedure]]", "[[Access check]]"]
status: draft
decl: wdm
---

## 어떻게 쓰이나

- 주요 필드: `SubjectSecurityContext`([[SECURITY_SUBJECT_CONTEXT]]), `OriginalDesiredAccess`, `RemainingDesiredAccess`, `PreviouslyGrantedAccess`.
- [[ObOpenObjectByName]]이 만들거나 받아서 [[Parse procedure|파스 루틴]](`IopParseDevice`, `ObpParseSymbolicLink`)에 넘긴다. `IRP_MJ_CREATE`에서는 `IrpSp->Parameters.Create.SecurityContext->AccessState`로 볼 수 있다.
- 검사가 진행되면서 허용된 권한이 `RemainingDesiredAccess`에서 `PreviouslyGrantedAccess`로 옮겨진다.

## 헷갈리는 점

- 이 구조체에도 "검사할지 여부"는 없다. 함께 넘어가는 `AccessMode`가 정한다.

## 확인 방법

- `dt nt!_ACCESS_STATE`

## 공식 레퍼런스 (Microsoft Learn)

> The ACCESS_STATE structure describes the state of an access in progress.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

### 필드

- [[ACCESS_STATE.OperationID|OperationID]] — 작업 ID
- [[ACCESS_STATE.SecurityEvaluated|SecurityEvaluated]] — 보안 평가 여부
- [[ACCESS_STATE.GenerateAudit|GenerateAudit]] — 감사 생성 여부
- [[ACCESS_STATE.GenerateOnClose|GenerateOnClose]] — 닫을 때 감사 생성 여부
- [[ACCESS_STATE.PrivilegesAllocated|PrivilegesAllocated]] — 권한 할당 여부
- [[ACCESS_STATE.Flags|Flags]] — 액세스 플래그
- [[ACCESS_STATE.RemainingDesiredAccess|RemainingDesiredAccess]] — 남은 요청 액세스
- [[ACCESS_STATE.PreviouslyGrantedAccess|PreviouslyGrantedAccess]] — 이미 부여된 액세스
- [[ACCESS_STATE.OriginalDesiredAccess|OriginalDesiredAccess]] — 원래 요청 액세스
- [[ACCESS_STATE.SubjectSecurityContext|SubjectSecurityContext]] — 주체 보안 컨텍스트
- [[ACCESS_STATE.SecurityDescriptor|SecurityDescriptor]] — 보안 설명자 포인터
- [[ACCESS_STATE.AuxData|AuxData]] — 보조 데이터
- [[ACCESS_STATE.Privileges|Privileges]] — 권한 공용체
- [[ACCESS_STATE.Privileges.InitialPrivilegeSet|Privileges.InitialPrivilegeSet]] — 초기 권한 집합
- [[ACCESS_STATE.Privileges.PrivilegeSet|Privileges.PrivilegeSet]] — 권한 집합
- [[ACCESS_STATE.AuditPrivileges|AuditPrivileges]] — 권한 사용 감사 여부
- [[ACCESS_STATE.ObjectName|ObjectName]] — 객체 이름
- [[ACCESS_STATE.ObjectTypeName|ObjectTypeName]] — 객체 유형 이름

### 출처

- Microsoft Learn: [ACCESS_STATE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_access_state)
