---
title: "Type confusion"
ko: "타입 혼동"
kind: bugclass
aliases: ["타입 혼동", "Type confusion bug"]
summary: "어떤 객체를 실제와 다른 타입으로 착각하고 다루는 버그. 필드 위치가 어긋나 엉뚱한 메모리를 읽고 쓴다."
related: ["[[OBJECT_TYPE]]", "[[ObReferenceObjectByHandle]]", "[[Arbitrary read-write]]"]
status: draft
---

## 어떻게 쓰이나

- 커널 예: [[ObReferenceObjectByHandle]]에 객체 종류를 `NULL`로 넘겨 아무 핸들이나 받은 뒤 특정 구조체로 간주. → [[OBJECT_TYPE]]
- union·태그 필드 검사 누락, [[win32k.sys]] GUI 객체 종류 혼동, 콜백에 넘어오는 컨텍스트 포인터를 잘못 해석.
- 결과적으로 포인터로 쓰면 안 되는 값을 포인터로 써서 [[Arbitrary read-write|임의 읽기·쓰기]]로 이어질 수 있다.

## 헷갈리는 점

- 커널에서는 객체 종류 확인을 [[Object Manager]]에 맡기는 것(종류 인자 지정)이 가장 간단한 예방이다.
