---
title: "NX / DEP"
ko: "실행 금지 비트 / 데이터 실행 방지"
kind: mitigation
aliases: ["DEP", "Data Execution Prevention", "XD bit", "No-eXecute", "NX bit"]
summary: "No-eXecute. 데이터 페이지를 실행할 수 없게 표시하는 CPU 기능. 사용자 모드에선 DEP라는 이름으로 부른다."
defined_in: "CPU 기능 · PTE 63번 비트"
related: ["[[PTE]]", "[[POOL_TYPE]]", "[[SMEP]]", "[[HVCI]]"]
status: draft
---

## 어떻게 쓰이나

- [[PTE]]의 63번 비트(NX/XD)가 켜진 페이지는 실행 불가.
- 커널: 풀 할당을 `NonPagedPoolNx`([[POOL_TYPE]])로, 스택·데이터 섹션을 NX로 둔다. 실행 시도 시 `ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY`(0xFC). → [[Bug check codes]]
- 사용자 모드: DEP(Data Execution Prevention). 스택·힙 셸코드를 막는다.

## 헷갈리는 점

- 옛 `NonPagedPool`은 실행 가능해서, 거기 데이터를 심고 실행하는 기법이 있었다.
- NX만으로는 기존 코드 조각을 엮는 ROP를 막지 못한다. → [[kCFG]], [[Kernel CET]]
