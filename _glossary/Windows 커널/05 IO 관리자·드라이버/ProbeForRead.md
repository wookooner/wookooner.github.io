---
title: "ProbeForRead"
ko: "사용자 버퍼 주소 검사"
kind: function
aliases: ["ProbeForWrite"]
summary: "사용자 모드 버퍼 주소 범위가 정말 사용자 영역이고 정렬이 맞는지 검사하는 함수. 실패하면 예외를 던진다."
defined_in: "ntoskrnl.exe · 익스포트 (wdm.h)"
related: ["[[SEH]]", "[[Type3InputBuffer]]", "[[Double fetch]]", "[[PreviousMode]]"]
status: draft
---

## 어떻게 쓰이나

- `ProbeForRead(Address, Length, Alignment);` / 쓰기용은 `ProbeForWrite`.
- 범위가 커널 주소에 걸치거나 정렬이 틀리면 `STATUS_ACCESS_VIOLATION`/`STATUS_DATATYPE_MISALIGNMENT` 예외 → 반드시 [[SEH|__try/__except]] 안에서.
- [[Type3InputBuffer|METHOD_NEITHER]] 버퍼, 시스템 서비스의 사용자 포인터 인자 검사에 쓴다.

## 헷갈리는 점

- **검사 시점과 사용 시점 사이에 사용자가 매핑을 바꿀 수 있다.** 그래서 프로브 후 사용도 `__try` 안에서, 그리고 값은 한 번만 복사해 쓴다. → [[Double fetch]]
- `Length`가 0이면 아무것도 검사하지 않고 통과한다. 길이 0 이후 포인터를 쓰는 코드가 있으면 위험.
- 커널이 넘긴 요청(`PreviousMode == KernelMode`)에는 보통 부르지 않는다. → [[PreviousMode]]
