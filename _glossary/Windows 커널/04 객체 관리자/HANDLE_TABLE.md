---
title: "_HANDLE_TABLE"
ko: "핸들 테이블"
kind: struct
aliases: ["HANDLE_TABLE", "HANDLE_TABLE_ENTRY", "ObjectTable"]
summary: "프로세스마다 하나씩 있는 핸들 → 객체 표. _EPROCESS의 ObjectTable 필드가 가리킨다."
defined_in: "ntoskrnl.exe · 비공개 구조체"
related: ["[[HANDLE]]", "[[EPROCESS]]", "[[OBJECT_HEADER]]"]
status: draft
---

## 어떻게 쓰이나

- 각 항목(`_HANDLE_TABLE_ENTRY`)에 [[OBJECT_HEADER]]를 가리키는 (인코딩된) 포인터와 GrantedAccess가 들어 있다.
- 핸들 값을 4로 나눈 값이 대략 인덱스다(하위 2비트는 태그).
- PID/TID → 객체 표(`PspCidTable`)도 같은 구조를 쓴다.

## 헷갈리는 점

- 항목의 포인터는 플래그 비트와 섞여 인코딩되어 있어 그대로 읽으면 안 된다. 빌드별 형식은 심볼·도구로 확인.

## 확인 방법

- `!handle 0 3 <PID>`, `dt nt!_HANDLE_TABLE`
