---
title: "Pool spray"
ko: "풀 스프레이"
kind: concept
aliases: ["Pool feng shui", "Heap spray", "Heap feng shui", "풀 스프레이", "Pool grooming"]
summary: "커널 풀에 같은 크기의 객체를 대량으로 할당해 메모리 배치를 공격자가 원하는 모양으로 만드는 기법(Pool feng shui)."
related: ["[[Kernel pool]]", "[[Use-after-free]]", "[[Pool overflow]]", "[[Segment heap]]"]
status: draft
---

## 어떻게 쓰이나

- 목적: [[Use-after-free]]로 비운 자리, 또는 [[Pool overflow]] 바로 뒤 자리에 공격자가 내용을 정한 객체가 오게 만들기.
- 사용자 모드에서 크기와 내용을 조절할 수 있는 커널 할당이 재료가 된다. 공개 연구에서 [[Named pipe]] 속성, [[WNF]] 데이터 등이 언급되었다.
- 구멍 만들기(일부 객체 해제), 크기별 버킷 맞추기가 핵심이다.

## 헷갈리는 점

- 풀 구현([[Segment heap]] 전후)에 따라 배치 규칙이 달라서, 옛 자료의 방법이 그대로 통하지 않는다.
- [[Pool tag|풀 태그]]는 배치를 정하지 않는다. 크기·풀 종류가 정한다.
- 이 노트는 개념 설명만 담는다.
