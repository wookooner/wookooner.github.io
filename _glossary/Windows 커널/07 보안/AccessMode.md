---
title: "AccessMode"
ko: "접근 모드 인자"
kind: variable
aliases: ["AccessMode == KernelMode"]
summary: "Ob·Se 계열 API가 받는 KPROCESSOR_MODE 인자. 이번 호출을 사용자 요청으로 보고 검사할지(UserMode), 커널이 직접 부른 것으로 보고 검사를 건너뛸지(KernelMode) 정한다."
defined_in: 'API 인자 이름 (타입 KPROCESSOR_MODE: KernelMode = 0, UserMode = 1). 예: ObReferenceObjectByHandle, ObOpenObjectByName, SeAccessCheck'
related: ["[[PreviousMode]]", "[[ObReferenceObjectByHandle]]", "[[ObOpenObjectByName]]", "[[Access check]]", "[[RtlIsSandboxedToken]]", "[[IO_NO_PARAMETER_CHECKING]]", "[[Access mode mismatch]]"]
status: draft
---

## 어떻게 쓰이나

- 보통은 호출자가 `ExGetPreviousMode()` 값을 그대로 넘긴다. 시스템 콜로 들어온 사용자 요청이면 UserMode다. → [[PreviousMode]]
- `ObReferenceObjectByHandle(..., AccessMode, ...)`: KernelMode면 핸들의 접근 권한 검사를 건너뛰고 커널 핸들도 받아 준다.
- `SeAccessCheck(..., AccessMode, ...)`: KernelMode면 보안 설명자를 보지 않고 요청한 권한을 준다.
- `IopCreateFile`은 `IO_NO_PARAMETER_CHECKING`이 있으면 AccessMode를 KernelMode로 정해 [[ObOpenObjectByName]]에 넘긴다. 이 값이 그대로 IRP의 `RequestorMode`가 된다.

## 헷갈리는 점

- PreviousMode는 스레드에 붙은 값이고, AccessMode는 함수마다 따로 넘기는 인자다. 커널 코드가 사용자 요청을 처리하면서 KernelMode를 넘기면 검사가 통째로 빠진다.
- 값 하나가 포인터 검사(MemAC)와 권한 검사(SecAC)를 함께 켜고 끈다. → [[SecAC and MemAC]]

## 확인 방법

- 호출부에서 AccessMode 자리에 상수 `KernelMode`(0)가 들어가는지 본다.
- 원문은 커널 디버거로 `RtlIsSandboxedToken`에 중단점을 걸어 넘어온 AccessMode를 확인했다. → [[RtlIsSandboxedToken]]
