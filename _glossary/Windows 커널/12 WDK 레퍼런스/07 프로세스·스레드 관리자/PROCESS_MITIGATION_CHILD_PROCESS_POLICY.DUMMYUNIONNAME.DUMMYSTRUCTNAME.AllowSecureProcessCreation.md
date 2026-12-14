---
title: "PROCESS_MITIGATION_CHILD_PROCESS_POLICY.DUMMYUNIONNAME.DUMMYSTRUCTNAME.AllowSecureProcessCreation"
ko: "보안 프로세스 생성 허용"
kind: field
summary: "이전에 생성이 차단된 경우, 자식 프로세스가 보안 프로세스가 아니면 자식 프로세스 생성을 거부한다."
defined_in: "PROCESS_MITIGATION_CHILD_PROCESS_POLICY의 필드 (ntddk.h)"
related: ["[[PROCESS_MITIGATION_CHILD_PROCESS_POLICY]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_process_mitigation_child_process_policy"
---

## 공식 설명

> Denies creation of child processes unless the child process is a secure process and if creation was previously blocked.

- 소속: [[PROCESS_MITIGATION_CHILD_PROCESS_POLICY]] (`ntddk.h`)

## 출처

- Microsoft Learn: [PROCESS_MITIGATION_CHILD_PROCESS_POLICY](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_process_mitigation_child_process_policy)
