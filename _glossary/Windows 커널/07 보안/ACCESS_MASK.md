---
title: "ACCESS_MASK"
ko: "접근 권한 마스크"
kind: type
aliases: ["Access mask", "DesiredAccess", "GENERIC_READ", "GENERIC_WRITE", "GENERIC_ALL", "THREAD_SET_CONTEXT", "GENERIC_MAPPING"]
summary: "요청하거나 허용된 접근 권한을 비트로 담은 32비트 값. 객체별 권한, 표준 권한, 일반(GENERIC) 권한으로 나뉜다."
defined_in: "SDK/WDK 헤더 (winnt.h, wdm.h) · typedef ULONG ACCESS_MASK"
related: ["[[Access check]]", "[[HANDLE]]", "[[Security descriptor]]", "[[ACCESS_STATE]]", "[[PreviousMode]]", "[[READ_CONTROL]]"]
status: draft
---

## 어떻게 쓰이나

- 비트 구성: 하위 16비트는 객체별 권한(`FILE_READ_DATA`, `THREAD_SET_CONTEXT` 등), 그 위는 표준 권한(`DELETE`, `READ_CONTROL`, `WRITE_DAC`, `WRITE_OWNER`, `SYNCHRONIZE`), 최상위는 `GENERIC_*`.
- `GENERIC_READ` 같은 일반 권한은 객체 타입의 `GENERIC_MAPPING`으로 실제 권한으로 바뀐다.
- 열 때 요청한 값(`DesiredAccess`)을 [[Security descriptor|보안 설명자]]와 비교하는 것이 [[Access check|접근 검사]]이고, 결과가 핸들의 허용 권한이 된다. → [[HANDLE]]

## 헷갈리는 점

- 핸들에 기록된 허용 권한(GrantedAccess)과 요청한 권한(`DesiredAccess`)은 다르다.
- AccessMode가 KernelMode면 마스크 내용과 상관없이 접근 검사가 통과된다. → [[PreviousMode]]

## 확인 방법

- `!handle <핸들> 3`의 GrantedAccess를 `.formats`로 비트 분해.
