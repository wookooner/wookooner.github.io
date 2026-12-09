---
title: "PEB"
ko: "프로세스 환경 블록"
kind: struct
aliases: ["_PEB", "Process Environment Block"]
summary: "Process Environment Block. 프로세스의 사용자 모드 메모리에 있는 정보 블록(로드된 DLL, 명령줄, 힙 등)."
defined_in: "ntdll.dll이 사용 · 사용자 모드 메모리"
related: ["[[TEB]]", "[[EPROCESS]]"]
status: draft
---

## 어떻게 쓰이나

- 사용자 모드 코드(로더, 런타임)가 쓰는 정보: `Ldr`(로드된 모듈 목록), `ProcessParameters`(명령줄·환경 변수), `ProcessHeap`, `BeingDebugged`.
- 커널의 [[EPROCESS|_EPROCESS]]의 `Peb` 필드가 이 주소를 가진다.
- x64 사용자 모드에서는 `gs:[60h]`로 읽는다(TEB를 거쳐서).

## 헷갈리는 점

- **사용자가 마음대로 바꿀 수 있는 메모리**다. 커널이 PEB 값을 믿으면 안 된다.
- [[EPROCESS|_EPROCESS]](커널 메모리)와 헷갈리지 말 것.

## 확인 방법

- `!peb`, `dt nt!_PEB`
