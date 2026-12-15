---
title: "MmUserProbeAddress"
ko: "사용자 주소 경계 변수"
kind: variable
decl: ntddk
aliases: ["MM_USER_PROBE_ADDRESS", "MmHighestUserAddress", "MmSystemRangeStart"]
summary: "사용자 주소 공간의 경계를 담은 커널 전역 변수. 사용자 포인터가 이 값보다 아래인지 비교하는 것이 MemAC의 기본이다."
defined_in: "ntddk.h · extern NTKERNELAPI 변수 (MM_USER_PROBE_ADDRESS 매크로가 이 값을 가리킴)"
related: ["[[ProbeForRead]]", "[[Virtual memory]]", "[[SecAC and MemAC]]", "[[PreviousMode]]"]
status: draft
---

## 어떻게 쓰이나

- [[ProbeForRead]]/`ProbeForWrite`는 `주소 + 길이`가 이 값을 넘거나 랩어라운드하면 접근 위반 예외를 던진다.
- 시스템 서비스가 사용자 포인터를 직접 읽을 때도 이 값과 비교해 커널 주소를 거른다.
- `MmHighestUserAddress`(사용자 영역 마지막 주소), `MmSystemRangeStart`(커널 영역 시작)와 함께 주소 공간 경계를 나타낸다. → [[Virtual memory]]

## 헷갈리는 점

- 이 비교는 AccessMode가 UserMode일 때만 한다. KernelMode로 넘어가면 커널 주소도 통과한다(MemAC 생략). → [[SecAC and MemAC]]
- 사용자 공간 맨 끝 64KB는 접근 불가 영역으로 남겨 두고, 그 시작 주소가 이 값이다.

## 확인 방법

- `dq nt!MmUserProbeAddress L1`, `dq nt!MmHighestUserAddress L1`
