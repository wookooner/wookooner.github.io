---
title: "SEH"
ko: "구조적 예외 처리"
kind: concept
aliases: ["__try", "__except", "Structured Exception Handling", "구조적 예외 처리"]
summary: "Structured Exception Handling. __try / __except로 예외(잘못된 메모리 접근 등)를 잡는 Windows의 예외 처리 방식."
related: ["[[ProbeForRead]]", "[[Type3InputBuffer]]", "[[Bug check]]"]
status: draft
---

## 어떻게 쓰이나

- 커널에서 **사용자 모드 포인터를 읽고 쓸 때는 반드시 `__try`/`__except`로 감싼다.** 사용자가 그 메모리를 언제든 해제할 수 있기 때문.
- [[ProbeForRead]], `MmProbeAndLockPages` 같은 함수는 실패하면 예외를 던지므로 역시 `__try` 안에서 부른다.

## 헷갈리는 점

- **모든 잘못된 접근을 잡아주지는 않는다.** 잘못된 *커널* 주소 접근이나 높은 [[IRQL]]에서의 페이지 폴트는 예외가 아니라 바로 [[Bug check]]다.
- `__try`가 있다고 [[Double fetch]] 문제가 해결되진 않는다. 값은 커널 버퍼로 한 번만 복사해서 쓴다.
