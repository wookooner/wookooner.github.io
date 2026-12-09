---
title: "PsActiveProcessHead"
ko: "활성 프로세스 리스트 머리"
kind: variable
summary: "모든 _EPROCESS의 ActiveProcessLinks가 걸리는 리스트의 머리(LIST_ENTRY). 익스포트되지 않는다."
defined_in: "ntoskrnl.exe · 내부 전역 변수"
related: ["[[ActiveProcessLinks]]", "[[LIST_ENTRY]]", "[[EPROCESS]]"]
status: draft
---

## 어떻게 쓰이나

- 프로세스 목록을 돌 때 시작점이다. [[ActiveProcessLinks]] 참고.
- 디버거·포렌식 도구가 심볼로 찾아 쓴다.

## 헷갈리는 점

- 익스포트되지 않아서 드라이버는 직접 쓸 수 없다. 정상 드라이버는 `ZwQuerySystemInformation` 등 문서화된 방법을 쓴다.

## 확인 방법

- `dl nt!PsActiveProcessHead`
