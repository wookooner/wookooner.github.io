---
title: "커널 풀"
ko: "Kernel pool"
kind: concept
aliases: ["Kernel pool", "Pool", "풀", "Paged pool", "Nonpaged pool", "페이지 풀", "비페이지 풀"]
summary: "커널의 동적 메모리(힙). 드라이버와 커널이 malloc처럼 쓰는 영역이다."
related: ["[[POOL_TYPE]]", "[[ExAllocatePool2]]", "[[ExFreePoolWithTag]]", "[[Pool tag]]", "[[POOL_HEADER]]", "[[Segment heap]]"]
status: draft
---

## 어떻게 쓰이나

- 할당: [[ExAllocatePool2]] (옛 API `ExAllocatePoolWithTag`), 해제: [[ExFreePoolWithTag]].
- 종류: 비페이지 풀(항상 메모리에 있음), 페이지 풀(page out 가능). → [[POOL_TYPE]]
- 할당마다 4바이트 [[Pool tag|풀 태그]]를 붙여 누가 할당했는지 추적한다.
- Windows 10 19H1부터 내부 구현이 [[Segment heap]]으로 바뀌었다.

## 헷갈리는 점

- 커널 힙 버그([[Pool overflow]], [[Use-after-free]])는 풀의 배치·헤더를 이용해 익스플로잇된다. 그래서 풀 구조는 버전마다 강화된다.
- "풀"이라는 이름 때문에 특별해 보이지만 개념상 힙이다.

## 확인 방법

- `!pool <주소>`, `!poolused`, `!poolfind <태그>`; 도구: poolmon
