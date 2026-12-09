---
title: "섹션 객체"
ko: "Section object"
kind: concept
aliases: ["Section object", "ZwCreateSection", "ZwMapViewOfSection", "ZwUnmapViewOfSection", "File mapping"]
summary: "공유 메모리·파일 매핑을 나타내는 커널 객체. 사용자 모드의 CreateFileMapping에 해당한다."
defined_in: "ntoskrnl.exe · Memory Manager"
related: ["[[Memory Manager]]", "[[Virtual memory]]", "[[Double fetch]]"]
status: draft
---

## 어떻게 쓰이나

- 만들기: `ZwCreateSection` → 주소 공간에 붙이기: `ZwMapViewOfSection` / 떼기: `ZwUnmapViewOfSection`.
- 실행 파일·DLL 로드도 이미지 섹션(`SEC_IMAGE`)을 매핑하는 방식이다.
- 커널과 사용자 프로세스가 같은 물리 메모리를 공유할 때 쓰인다.

## 헷갈리는 점

- 공유 메모리는 상대방이 언제든 바꿀 수 있다. 커널이 공유 메모리 값을 여러 번 읽으면 [[Double fetch]]가 된다.
- "섹션"은 PE 파일의 섹션(.text, .data)과 다른 뜻이다.

## 확인 방법

- `!object`, `!ca <ControlArea>`
