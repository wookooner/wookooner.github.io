---
title: "Nt 함수 vs Zw 함수"
ko: "Nt vs Zw"
kind: concept
aliases: ["Nt vs Zw", "Zw 함수", "Nt 함수", "ZwXxx", "NtXxx", "Zw*"]
summary: "같은 시스템 서비스의 두 이름. 커널 안에서 부를 때 PreviousMode 처리가 달라서 드라이버는 보통 Zw를 쓴다."
related: ["[[PreviousMode]]", "[[System call]]", "[[Access mode mismatch]]", "[[Function prefixes]]", "[[NtOpenFile]]"]
status: draft
---

## 어떻게 쓰이나

- 사용자 모드(ntdll)에서는 `NtXxx`와 `ZwXxx`가 같은 스텁이다.
- 커널 모드에서 **`ZwXxx`** 를 부르면 시스템 콜 경로를 다시 타면서 [[PreviousMode]]가 **KernelMode**로 설정된다 → 인자를 신뢰하고 접근 검사를 생략한다.
- 커널 모드에서 **`NtXxx`** 를 직접 부르면 현재 스레드의 PreviousMode가 그대로 남는다. 사용자 요청을 처리하던 스레드라면 UserMode라서, 커널 버퍼를 넘기면 "사용자 주소 아님"으로 실패하거나 검사가 붙는다.

## 헷갈리는 점

- 드라이버가 사용자에게 받은 핸들을 `Zw`로 다루면 접근 검사가 생략될 수 있다 → [[Access mode mismatch]]. 이때는 `OBJ_FORCE_ACCESS_CHECK`를 쓴다.
- 문서·분석글에 둘이 섞여 나와도 같은 서비스 번호를 가리킨다.
