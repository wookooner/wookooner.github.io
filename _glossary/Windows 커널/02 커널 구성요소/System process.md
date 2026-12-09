---
title: "System 프로세스"
ko: "System process"
kind: concept
aliases: ["System process", "PID 4"]
summary: "PID 4인 특별한 프로세스. 커널 스레드가 여기에 속하고, 토큰은 SYSTEM 권한이다."
related: ["[[PsInitialSystemProcess]]", "[[SYSTEM account]]", "[[Token stealing]]"]
status: draft
---

## 어떻게 쓰이나

- 드라이버의 [[DriverEntry]], 작업 큐 스레드 등 커널이 만든 스레드는 System 프로세스 소속이다.
- [[PsInitialSystemProcess]]가 이 프로세스의 [[EPROCESS|_EPROCESS]]를 가리킨다.
- [[Token stealing|토큰 탈취]]에서 복사해 오는 대상이 이 프로세스의 [[TOKEN|토큰]]이다.

## 헷갈리는 점

- "System" 프로세스(PID 4)와 "System Idle Process"(PID 0)는 다르다.
- 커널 핸들(`OBJ_KERNEL_HANDLE`)은 System 프로세스의 핸들 테이블에 들어간다. → [[OBJECT_ATTRIBUTES]]

## 확인 방법

- WinDbg: `!process 4 0` 또는 `dt nt!_EPROCESS poi(nt!PsInitialSystemProcess)`
