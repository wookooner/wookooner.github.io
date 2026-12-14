---
title: "KEY_NODE_INFORMATION"
ko: "키 노드 정보"
kind: struct
summary: "KEY_NODE_INFORMATION 구조체는 레지스트리 (하위) 키에 대해 사용 가능한 기본 정보를 정의한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_key_node_information"
---

## 공식 설명

> The KEY_NODE_INFORMATION structure defines the basic information available for a registry (sub)key.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[KEY_NODE_INFORMATION.LastWriteTime|LastWriteTime]] — 마지막 기록 시간
- [[KEY_NODE_INFORMATION.TitleIndex|TitleIndex]] — 제목 인덱스(무시)
- [[KEY_NODE_INFORMATION.ClassOffset|ClassOffset]] — 클래스 오프셋
- [[KEY_NODE_INFORMATION.ClassLength|ClassLength]] — 클래스 이름 길이
- [[KEY_NODE_INFORMATION.NameLength|NameLength]] — 키 이름 길이
- [[KEY_NODE_INFORMATION.Name|Name]] — 키 이름

## 출처

- Microsoft Learn: [KEY_NODE_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_key_node_information)
