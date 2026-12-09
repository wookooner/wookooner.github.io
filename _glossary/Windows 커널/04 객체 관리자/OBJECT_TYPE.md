---
title: "_OBJECT_TYPE"
ko: "객체 종류"
kind: struct
aliases: ["OBJECT_TYPE", "PsProcessType", "IoFileObjectType", "ObjectTypes"]
summary: "객체 종류(Process, Thread, File, Event 등)를 정의하는 구조체. 종류별 콜백과 허용 권한 매핑을 담는다."
defined_in: "ntoskrnl.exe · 비공개 구조체"
related: ["[[Kernel object]]", "[[OBJECT_HEADER]]", "[[ObReferenceObjectByHandle]]", "[[Type confusion]]"]
status: draft
---

## 어떻게 쓰이나

- 종류마다 하나씩 있고, 이름은 `\ObjectTypes` 디렉터리에 있다.
- `TypeInfo` 안에 열기/닫기/삭제/파싱 콜백, 접근 권한 매핑(`GENERIC_READ` → 실제 권한), 풀 종류가 있다.
- 드라이버 코드에서는 `*PsProcessType`, `*IoFileObjectType` 같은 익스포트 변수로 종류를 지정한다. → [[ObReferenceObjectByHandle]]

## 헷갈리는 점

- [[ObReferenceObjectByHandle]]에 종류를 `NULL`로 넘기면 아무 종류나 통과한다. 엉뚱한 객체를 받는 [[Type confusion]] 원인이 될 수 있다.

## 확인 방법

- `!object \ObjectTypes`, `dt nt!_OBJECT_TYPE`
