---
title: "HANDLE"
ko: "핸들"
kind: type
aliases: ["Handle", "핸들", "CloseHandle", "GrantedAccess"]
summary: "프로세스별 핸들 테이블의 인덱스 값. 사용자 모드가 커널 객체를 가리킬 때 쓰는 번호표."
defined_in: "WDK 헤더 · typedef void *HANDLE"
related: ["[[HANDLE_TABLE]]", "[[ObReferenceObjectByHandle]]", "[[ZwClose]]", "[[OBJECT_ATTRIBUTES]]", "[[Access check]]"]
status: draft
---

## 어떻게 쓰이나

- `CreateFile`, `OpenProcess` 등이 돌려주는 값. 그 프로세스의 [[HANDLE_TABLE]]에서 객체 포인터와 허용 권한(GrantedAccess)을 찾는 키다.
- 커널이 핸들로 객체를 얻을 때: [[ObReferenceObjectByHandle]] (타입·권한 검사 포함).
- 다 쓰면 `CloseHandle` / [[ZwClose]]로 닫는다.

## 헷갈리는 점

- **핸들 값은 프로세스마다 의미가 다르다.** 같은 숫자라도 다른 프로세스에선 다른 객체.
- 커널 핸들(`OBJ_KERNEL_HANDLE`)은 [[System process|System 프로세스]] 테이블에 있어서 사용자 프로세스가 건드릴 수 없다. 드라이버가 사용자 프로세스 문맥에서 이 플래그 없이 핸들을 만들면 그 사용자가 핸들을 쓸 수 있다.
- 접근 검사는 핸들을 **열 때** 한 번. 이후엔 GrantedAccess만 본다. → [[Access check]]

## 확인 방법

- `!handle <값> 7`, 도구: Process Explorer, `handle.exe`
