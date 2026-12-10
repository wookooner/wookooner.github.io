---
title: "SECURITY_SUBJECT_CONTEXT"
ko: "보안 주체 컨텍스트"
kind: struct
aliases: ["_SECURITY_SUBJECT_CONTEXT", "SeCaptureSubjectContext", "SeReleaseSubjectContext", "SubjectSecurityContext", "SubjectContext"]
summary: "접근 검사 시점의 '누가 요청했나'를 담은 구조체. 현재 스레드의 가장 토큰과 프로세스의 기본 토큰을 붙잡아 둔다."
defined_in: "WDK 헤더 (wdm.h) · 필드는 불투명하게 다루라고 권고"
related: ["[[TOKEN]]", "[[Impersonation]]", "[[Access check]]", "[[ACCESS_STATE]]", "[[SePrivilegeCheck]]"]
status: draft
---

## 어떻게 쓰이나

- 필드: `ClientToken`(가장 토큰), `ImpersonationLevel`, `PrimaryToken`(프로세스 토큰), `ProcessAuditId`. → [[TOKEN]], [[Impersonation]]
- `SeCaptureSubjectContext`로 채우고, `SeAccessCheck`/[[SePrivilegeCheck]]에 넘기고, `SeReleaseSubjectContext`로 놓는다.
- [[ACCESS_STATE]] 안에 `SubjectSecurityContext`로 들어 있어서 객체 열기 과정 내내 따라다닌다.

## 헷갈리는 점

- "누구인가"(토큰)만 담는다. "검사할지 말지"는 따로 넘기는 `AccessMode`가 정한다. 토큰이 샌드박스여도 AccessMode가 KernelMode면 검사가 통과된다. → [[SecAC and MemAC]]

## 확인 방법

- `dt nt!_SECURITY_SUBJECT_CONTEXT`
