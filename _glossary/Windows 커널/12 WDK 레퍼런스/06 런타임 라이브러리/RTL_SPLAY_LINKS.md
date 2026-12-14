---
title: "RTL_SPLAY_LINKS"
ko: "splay 링크 구조체"
kind: struct
aliases: ["PRTL_SPLAY_LINKS"]
summary: "RTL_SPLAY_LINKS 구조체는 불투명 구조체이며 시스템이 splay 링크 트리 노드를 나타내는 데 사용한다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_rtl_splay_links"
---

## 공식 설명

> The RTL_SPLAY_LINKS structure is an opaque structure and is used by the system to represent a splay link tree node.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Available in all supported versions of Windows. |

## 필드

- [[RTL_SPLAY_LINKS.Parent|Parent]] — 부모 노드 포인터
- [[RTL_SPLAY_LINKS.LeftChild|LeftChild]] — 왼쪽 자식 노드 포인터
- [[RTL_SPLAY_LINKS.RightChild|RightChild]] — 오른쪽 자식 노드 포인터

## 출처

- Microsoft Learn: [RTL_SPLAY_LINKS](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_rtl_splay_links)
