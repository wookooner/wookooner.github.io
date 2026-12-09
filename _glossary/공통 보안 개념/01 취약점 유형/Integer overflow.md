---
title: "Integer overflow"
ko: "정수 오버플로"
kind: bugclass
aliases: ["Integer underflow", "Integer wraparound", "정수 오버플로", "Signedness bug", "RtlULongMult"]
summary: "정수 계산 결과가 타입 범위를 넘어 작은 값(또는 음수)으로 돌아가는 버그. 크기 계산에서 생기면 메모리 오염으로 이어진다."
related: ["[[Pool overflow]]", "[[ExAllocatePool2]]", "[[UNICODE_STRING]]"]
status: draft
---

## 어떻게 쓰이나

- 전형: `할당 크기 = 개수 * 원소크기` 가 넘쳐 아주 작은 버퍼가 할당됨 → 원래 개수만큼 복사 → [[Pool overflow]].
- 덧셈 넘침(`길이 + 헤더`), 뺄셈 아래로 넘침(`길이 - 4`가 음수 → 큰 부호 없는 값), 32비트/64비트 변환, `USHORT` 길이([[UNICODE_STRING]])도 흔한 원인.
- 막는 법: `ntintsafe.h`의 `RtlULongMult`, `RtlSizeTAdd` 같은 검사 함수.

## 헷갈리는 점

- 부호 있는/없는 비교 섞임(signedness)도 같은 계열로 다룬다.
- C 표준상 부호 있는 정수 넘침은 정의되지 않은 동작이라, 컴파일러가 검사 코드를 지워버릴 수도 있다.
