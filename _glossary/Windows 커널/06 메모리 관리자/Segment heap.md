---
title: "세그먼트 힙"
ko: "Segment heap"
kind: concept
aliases: ["Segment heap", "LFH", "Low Fragmentation Heap", "VS allocator"]
summary: "Windows 10에서 도입된 새 힙 구현. 19H1(1903)부터 커널 풀도 이 구조를 쓴다."
related: ["[[Kernel pool]]", "[[POOL_HEADER]]", "[[Pool spray]]"]
status: draft
---

## 어떻게 쓰이나

- 할당 크기에 따라 다른 백엔드: LFH(작은 크기, 같은 크기끼리 묶음), VS(가변 크기), Segment, Large.
- 커널 풀 함수([[ExAllocatePool2]])는 그대로지만 내부 배치·헤더가 바뀌었다.

## 헷갈리는 점

- 19H1 이전 자료의 풀 익스플로잇 기법(헤더 조작 등)은 그대로 통하지 않는다. 자료를 읽을 때 대상 버전을 꼭 확인.
- 사용자 모드의 세그먼트 힙(일부 앱에 적용)과 같은 설계를 공유한다.

## 확인 방법

- `!pool`이 세그먼트 힙 정보를 함께 표시한다(디버거 버전에 따라 다름).
