---
title: "MmGetSystemRoutineAddress"
ko: "커널 익스포트 함수 주소 찾기"
kind: function
summary: "이름으로 ntoskrnl·HAL의 익스포트 함수 주소를 얻는 함수. 새 버전에만 있는 API를 안전하게 쓸 때 쓴다."
defined_in: "ntoskrnl.exe · 익스포트 (wdm.h)"
related: ["[[ntoskrnl.exe]]", "[[UNICODE_STRING]]"]
status: draft
---

## 어떻게 쓰이나

- `PVOID MmGetSystemRoutineAddress(PUNICODE_STRING SystemRoutineName);`
- 예: 최신 Windows에만 있는 함수를 찾아 있으면 쓰고, 없으면(`NULL`) 대체 경로.

## 헷갈리는 점

- ntoskrnl·HAL 익스포트만 찾는다. 다른 드라이버의 함수는 못 찾는다.
- 익스포트 안 된 내부 함수(`Ki*`, `Psp*` 등)는 찾을 수 없다.
