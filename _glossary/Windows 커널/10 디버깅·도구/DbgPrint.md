---
title: "DbgPrint"
ko: "커널 디버그 출력"
kind: function
aliases: ["DbgPrintEx", "KdPrint", "DebugView"]
summary: "커널 디버거로 문자열을 출력하는 함수(printf 형식). 드라이버 디버깅의 기본 도구."
defined_in: "ntoskrnl.exe · 익스포트 (wdm.h)"
related: ["[[Debug Print Filter]]", "[[WinDbg]]"]
status: draft
---

## 어떻게 쓰이나

- `DbgPrint("value = %d\n", v);` / 구성요소·수준 지정: `DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, ...)`.
- `KdPrint((...))` 매크로는 디버그 빌드에서만 출력된다(괄호 두 겹).
- 출력은 WinDbg 또는 DebugView에서 본다. 기본으로 걸러지므로 [[Debug Print Filter]] 설정이 필요할 수 있다.

## 헷갈리는 점

- 유니코드 형식(`%wZ`, `%ws`, `%S`)은 `PASSIVE_LEVEL`에서만 써야 한다. → [[IRQL]]
- 한 번에 출력할 수 있는 길이에 제한이 있다(약 512바이트).
- 출시 드라이버에 민감한 값(주소 등)을 찍는 DbgPrint가 남아 있으면 정보 누출 통로가 될 수 있다.
