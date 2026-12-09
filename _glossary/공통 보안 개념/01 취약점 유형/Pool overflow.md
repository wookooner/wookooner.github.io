---
title: "Pool overflow"
ko: "풀 오버플로"
kind: bugclass
aliases: ["Pool overflow", "Kernel pool overflow", "Heap overflow", "풀 오버플로", "Buffer overflow", "버퍼 오버플로"]
summary: "커널 풀에 할당한 버퍼의 끝을 넘어 쓰는 버그. 이웃 블록의 데이터나 헤더를 덮어쓴다."
related: ["[[Kernel pool]]", "[[POOL_HEADER]]", "[[Integer overflow]]", "[[Driver Verifier]]", "[[IOCTL]]"]
status: draft
---

## 어떻게 쓰이나

- 흔한 원인: 사용자가 준 길이로 [[RtlCopyMemory|복사]]하면서 목적지 크기를 확인하지 않음, 크기 계산의 [[Integer overflow]], 문자열 끝 처리 실수([[UNICODE_STRING]]).
- [[IOCTL]] 처리기에서 입력 길이 검사 누락이 대표적이다.
- 이웃 블록에 무엇이 오는지 공격자가 조절하면(Pool feng shui, [[Pool spray]]) 의미 있는 객체를 덮어쓸 수 있다.

## 헷갈리는 점

- BSOD는 오버플로 순간이 아니라 나중에 그 블록이 해제·사용될 때 난다(`BAD_POOL_HEADER` 0x19 등). → [[POOL_HEADER]]
- [[Driver Verifier]]의 Special Pool을 켜면 버퍼 끝 바로 뒤가 접근 불가 페이지라 오버플로 지점에서 바로 멈춘다.
- 풀 내부 구조는 버전마다 다르다. → [[Segment heap]]
