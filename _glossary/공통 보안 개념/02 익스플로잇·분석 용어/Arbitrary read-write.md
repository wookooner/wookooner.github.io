---
title: "Arbitrary read/write"
ko: "임의 읽기·쓰기"
kind: concept
aliases: ["Arbitrary read/write", "Arbitrary read", "Arbitrary write", "Write-What-Where", "임의 쓰기", "임의 읽기", "R/W primitive"]
summary: "공격자가 원하는 커널 주소의 값을 읽거나 쓸 수 있는 능력(primitive). 커널 익스플로잇의 중간 목표다."
related: ["[[Type3InputBuffer]]", "[[Token stealing]]", "[[HVCI]]", "[[LPE]]", "[[Info leak]]"]
status: draft
---

## 어떻게 쓰이나

- 원인 예: 사용자 포인터를 검사 없이 사용([[Type3InputBuffer|METHOD_NEITHER]] + [[ProbeForRead]] 누락), [[Type confusion]], 오염된 객체의 포인터 필드.
- "Write-What-Where"(무엇을 어디에 쓸지 고를 수 있음)라는 표현도 같은 뜻이다.
- 이 능력을 얻으면 [[Token stealing]]이나 특권 비트 변경 같은 data-only 공격으로 [[LPE]]를 완성할 수 있다.

## 헷갈리는 점

- [[HVCI]]는 코드 실행을 막지만 데이터 쓰기는 막지 못한다. 반대로 [[KDP]]로 보호된 데이터는 쓸 수 없다.
- 읽기만 되는 버그도 [[KASLR]] 우회용 [[Info leak]]로 가치가 있다.
