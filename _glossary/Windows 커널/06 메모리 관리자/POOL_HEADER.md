---
title: "_POOL_HEADER"
ko: "풀 블록 헤더"
kind: struct
aliases: ["POOL_HEADER", "PoolTag", "BlockSize"]
summary: "풀 블록 앞에 붙는 작은 헤더. 블록 크기, 풀 종류, 풀 태그 등을 담는다."
defined_in: "ntoskrnl.exe · 비공개 구조체"
related: ["[[Kernel pool]]", "[[Pool overflow]]", "[[Segment heap]]", "[[Bug check codes]]"]
status: draft
---

## 어떻게 쓰이나

- 필드: `PreviousSize`, `PoolIndex`, `BlockSize`, `PoolType`, `PoolTag`, `ProcessBilled` 등.
- [[Segment heap]] 도입 이후에도 많은 블록 앞에 `_POOL_HEADER`가 남아 있지만, 그 앞뒤로 세그먼트 힙 자체 헤더가 추가되었다(구성은 버전별, 확인 필요).

## 헷갈리는 점

- [[Pool overflow]]가 다음 블록의 헤더를 깨뜨리면 해제 시점에 `BAD_POOL_HEADER`(0x19) 등으로 BSOD가 난다. 크래시 위치는 오버플로 지점이 아닌 경우가 많다.
- [[Driver Verifier]]의 Special Pool을 켜면 오버플로 지점에서 바로 멈춰 원인을 찾기 쉽다.

## 확인 방법

- `!pool <주소>`, `dt nt!_POOL_HEADER`
