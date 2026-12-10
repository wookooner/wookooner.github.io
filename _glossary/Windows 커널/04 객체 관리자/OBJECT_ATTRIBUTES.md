---
title: "OBJECT_ATTRIBUTES"
ko: "객체 속성"
kind: struct
aliases: ["_OBJECT_ATTRIBUTES", "InitializeObjectAttributes", "OBJ_KERNEL_HANDLE", "OBJ_CASE_INSENSITIVE", "OBJECT_ATTRIBUTES.Attributes"]
summary: "객체를 열거나 만들 때 이름·속성·보안을 넘기는 구조체. Zw*/Nt* 함수 대부분이 받는다."
defined_in: "WDK 헤더 (ntdef.h) · 공개 구조체"
related: ["[[UNICODE_STRING]]", "[[HANDLE]]", "[[Nt vs Zw]]", "[[Access mode mismatch]]", "[[OBJ_FORCE_ACCESS_CHECK]]"]
status: draft
---

## 어떻게 쓰이나

- 필드: `ObjectName`([[UNICODE_STRING]]), `RootDirectory`(상대 경로 기준 핸들), `Attributes`(플래그), `SecurityDescriptor`.
- 초기화 매크로: `InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);`
- 주요 플래그: `OBJ_KERNEL_HANDLE`(커널 핸들), `OBJ_CASE_INSENSITIVE`, `OBJ_FORCE_ACCESS_CHECK`(KernelMode 호출이어도 접근 검사 강제).

## 헷갈리는 점

- 드라이버가 `OBJ_KERNEL_HANDLE`을 빠뜨리면 현재 사용자 프로세스 핸들 테이블에 핸들이 생겨 사용자가 그 핸들을 쓸 수 있다. → [[HANDLE]]
- 사용자 경로로 `Zw*`를 부를 때 `OBJ_FORCE_ACCESS_CHECK`가 없으면 [[Access mode mismatch]].
