---
title: "_OBJECT_HEADER"
ko: "객체 헤더"
kind: struct
aliases: ["OBJECT_HEADER", "PointerCount", "HandleCount", "TypeIndex"]
summary: "모든 커널 객체 본체 바로 앞에 붙는 공통 헤더. 참조 카운트, 핸들 카운트, 종류, 보안 정보를 담는다."
defined_in: "ntoskrnl.exe · 비공개 구조체"
related: ["[[Kernel object]]", "[[OBJECT_TYPE]]", "[[Reference count]]", "[[POOL_HEADER]]"]
status: draft
---

## 어떻게 쓰이나

- 필드: `PointerCount`(참조 수), `HandleCount`, `TypeIndex`(종류), `SecurityDescriptor`, `InfoMask`(이름 등 선택 헤더 유무), 그리고 맨 끝 `Body`.
- 객체 본체 주소에서 `Body` 필드 오프셋만큼 빼면 헤더 주소다.
- 그 앞쪽에 선택 헤더(이름 정보 `_OBJECT_HEADER_NAME_INFO` 등)가 붙을 수 있다.

## 헷갈리는 점

- `TypeIndex`는 최근 빌드에서 그대로 쓰지 않고 인코딩되어 있다(쿠키와 XOR). 종류는 `!object`로 확인하는 게 안전하다.
- 풀 할당 기준으로는 [[POOL_HEADER]] → (선택 헤더) → `_OBJECT_HEADER` → 본체 순서.

## 확인 방법

- `!object <본체주소>`, `dt nt!_OBJECT_HEADER`
