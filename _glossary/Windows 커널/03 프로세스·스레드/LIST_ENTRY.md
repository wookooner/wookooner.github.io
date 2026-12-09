---
title: "LIST_ENTRY"
ko: "이중 연결 리스트 노드"
kind: struct
aliases: ["_LIST_ENTRY", "CONTAINING_RECORD", "Flink", "Blink", "InitializeListHead", "RemoveEntryList"]
summary: "커널 전체에서 쓰는 이중 연결 리스트 노드(Flink, Blink). 구조체 안에 넣어서 연결한다."
defined_in: "WDK 헤더 (ntdef.h) · 공개 구조체"
related: ["[[ActiveProcessLinks]]", "[[Bug check codes]]"]
status: draft
---

## 어떻게 쓰이나

- `typedef struct _LIST_ENTRY { struct _LIST_ENTRY *Flink; struct _LIST_ENTRY *Blink; } LIST_ENTRY;`
- 리스트에 넣고 싶은 구조체 안에 `LIST_ENTRY` 필드를 둔다(예: [[ActiveProcessLinks]]).
- 노드에서 바깥 구조체 시작 주소를 구할 때 `CONTAINING_RECORD(주소, 구조체타입, 필드이름)` 매크로를 쓴다.
- 함수: `InitializeListHead`, `InsertTailList`, `RemoveEntryList`.

## 헷갈리는 점

- `Flink`는 다음 **노드(LIST_ENTRY)** 를 가리키지 다음 구조체 시작을 가리키지 않는다.
- 최근 Windows는 `RemoveEntryList` 등에서 연결이 깨졌는지 검사하고, 깨지면 `KERNEL_SECURITY_CHECK_FAILURE`(0x139)로 멈춘다. → [[Bug check codes]]
- 단일 연결 리스트는 `SINGLE_LIST_ENTRY` / `SLIST_ENTRY`.

## 확인 방법

- `dt nt!_LIST_ENTRY`, `dl <주소>`, `!list`
