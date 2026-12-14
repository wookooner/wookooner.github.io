---
title: "PROCESS_MITIGATION_CHILD_PROCESS_POLICY"
ko: "자식 프로세스 완화 정책"
kind: struct
summary: "자식 프로세스 생성에 대한 정책 정보를 저장한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_process_mitigation_child_process_policy"
---

## 공식 설명

> Stores policy information about creating child processes.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Windows 10, version 1709 |

## 필드

- [[PROCESS_MITIGATION_CHILD_PROCESS_POLICY.DUMMYUNIONNAME|DUMMYUNIONNAME]]
- [[PROCESS_MITIGATION_CHILD_PROCESS_POLICY.DUMMYUNIONNAME.Flags|DUMMYUNIONNAME.Flags]] — 플래그
- [[PROCESS_MITIGATION_CHILD_PROCESS_POLICY.DUMMYUNIONNAME.DUMMYSTRUCTNAME|DUMMYUNIONNAME.DUMMYSTRUCTNAME]]
- [[PROCESS_MITIGATION_CHILD_PROCESS_POLICY.DUMMYUNIONNAME.DUMMYSTRUCTNAME.NoChildProcessCreation|DUMMYUNIONNAME.DUMMYSTRUCTNAME.NoChildProcessCreation]] — 자식 프로세스 생성 금지
- [[PROCESS_MITIGATION_CHILD_PROCESS_POLICY.DUMMYUNIONNAME.DUMMYSTRUCTNAME.AuditNoChildProcessCreation|DUMMYUNIONNAME.DUMMYSTRUCTNAME.AuditNoChildProcessCreation]] — 자식 프로세스 생성 감사
- [[PROCESS_MITIGATION_CHILD_PROCESS_POLICY.DUMMYUNIONNAME.DUMMYSTRUCTNAME.AllowSecureProcessCreation|DUMMYUNIONNAME.DUMMYSTRUCTNAME.AllowSecureProcessCreation]] — 보안 프로세스 생성 허용
- [[PROCESS_MITIGATION_CHILD_PROCESS_POLICY.DUMMYUNIONNAME.DUMMYSTRUCTNAME.ReservedFlags|DUMMYUNIONNAME.DUMMYSTRUCTNAME.ReservedFlags]] — 예약된 플래그

## 출처

- Microsoft Learn: [PROCESS_MITIGATION_CHILD_PROCESS_POLICY](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_process_mitigation_child_process_policy)
