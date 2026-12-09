---
title: "KeStackAttachProcess"
ko: "다른 프로세스 주소 공간에 붙기"
kind: function
aliases: ["KeUnstackDetachProcess", "KAPC_STATE", "KeAttachProcess"]
summary: "현재 스레드를 잠시 다른 프로세스의 주소 공간에 붙이는 함수. 그 프로세스의 사용자 메모리를 읽고 쓸 때 쓴다."
defined_in: "ntoskrnl.exe · 익스포트 (ntifs.h)"
related: ["[[CR3]]", "[[PsGetCurrentProcess]]", "[[Virtual memory]]"]
status: draft
---

## 어떻게 쓰이나

- `KeStackAttachProcess(PEPROCESS Process, PKAPC_STATE ApcState);` … 작업 … `KeUnstackDetachProcess(ApcState);`
- 붙는 동안 [[CR3]]가 대상 프로세스 것으로 바뀌어 그 프로세스의 사용자 주소가 보인다.

## 헷갈리는 점

- attach 중 [[PsGetCurrentProcess]]는 대상 프로세스를 돌려준다.
- 반드시 detach 해야 한다. 짝이 안 맞으면 [[Bug check]].
- 옛 API `KeAttachProcess`는 쓰지 않는다.
