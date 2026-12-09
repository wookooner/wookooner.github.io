---
title: "Double fetch"
ko: "이중 읽기"
kind: bugclass
aliases: ["TOCTOU", "Time-of-check to time-of-use", "이중 읽기", "Double-fetch"]
summary: "커널이 사용자 메모리의 같은 값을 두 번 읽는 버그. 검사할 때와 쓸 때 사이에 사용자가 값을 바꿔 검사를 무력화한다."
related: ["[[Race condition]]", "[[ProbeForRead]]", "[[Type3InputBuffer]]", "[[MDL]]"]
status: draft
---

## 어떻게 쓰이나

- 예: 길이를 사용자 버퍼에서 읽어 검사 → 복사할 때 길이를 **다시** 사용자 버퍼에서 읽음 → 그 사이 다른 스레드가 큰 값으로 바꿈 → [[Pool overflow]].
- 올바른 처리: 사용자 값은 커널 지역 변수나 커널 버퍼로 **한 번만** 복사하고, 이후엔 그 복사본만 쓴다.
- 사용자 포인터를 직접 받는 [[Type3InputBuffer|METHOD_NEITHER]], 공유 메모리([[MDL]], [[Section object]], [[IO Ring|I/O Ring]])에서 생긴다.

## 헷갈리는 점

- TOCTOU(Time-Of-Check to Time-Of-Use)의 한 종류다. 일반적인 [[Race condition]]보다 범위가 좁다(사용자↔커널 메모리 경계).
- [[ProbeForRead]]와 [[SEH|__try]]는 주소 유효성 문제를 다룰 뿐, double fetch를 막지 못한다.
- 컴파일러 최적화 때문에 소스에는 한 번 읽는데 기계어에선 두 번 읽는 경우도 있다(volatile 접근 필요).
