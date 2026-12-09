---
title: "Uninitialized memory"
ko: "초기화되지 않은 메모리"
kind: bugclass
aliases: ["Uninitialized memory", "Uninitialized variable", "초기화되지 않은 메모리", "InitAll"]
summary: "초기화하지 않은 스택·풀 메모리를 사용하거나 사용자에게 돌려주는 버그. 이전 데이터(커널 주소 등)가 새어 나간다."
related: ["[[Info leak]]", "[[ExAllocatePool2]]", "[[SystemBuffer]]", "[[IO_STATUS_BLOCK]]"]
status: draft
---

## 어떻게 쓰이나

- 정보 누출: 구조체 일부 필드·패딩을 채우지 않고 사용자에게 복사, [[SystemBuffer]] 출력 길이를 실제보다 크게 돌려줌. → [[Info leak]]
- 제어 흐름 오염: 초기화 안 된 포인터를 그대로 사용.
- 막는 법: `RtlZeroMemory`, `= {0}` 초기화, [[ExAllocatePool2]](기본 0 초기화) 사용.

## 헷갈리는 점

- Microsoft는 커널 빌드에 스택 변수 자동 초기화(InitAll)를 적용해 이 유형을 크게 줄였다. 풀 쪽은 ExAllocatePool2로 전환 중이다.
- 구조체 패딩 바이트는 필드를 모두 채워도 초기화되지 않을 수 있다.
