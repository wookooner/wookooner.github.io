---
title: "Process Manager"
ko: "프로세스 관리자"
kind: component
aliases: ["프로세스 관리자"]
summary: "프로세스와 스레드의 생성·종료·조회를 맡는 실행부 구성요소. 함수 접두사 Ps."
defined_in: "ntoskrnl.exe · Ps*/Psp* 함수"
related: ["[[EPROCESS]]", "[[ETHREAD]]", "[[Kernel callbacks]]", "[[PsLookupProcessByProcessId]]"]
status: draft
---

## 어떻게 쓰이나

- 프로세스마다 [[EPROCESS|_EPROCESS]], 스레드마다 [[ETHREAD|_ETHREAD]]를 만든다.
- 조회 함수: [[PsLookupProcessByProcessId]], [[PsGetCurrentProcess]].
- 보안 제품이 쓰는 [[Kernel callbacks|프로세스·스레드·이미지 로드 콜백]]을 제공한다.

## 헷갈리는 점

- 프로세스 생성의 사용자 모드 부분(CreateProcess의 대부분)은 kernel32/ntdll에서, 커널 객체 생성은 `NtCreateUserProcess`에서 일어난다.
