---
title: "KEY_BASIC_INFORMATION"
ko: "키 기본 정보"
kind: struct
summary: "KEY_BASIC_INFORMATION 구조체는 레지스트리 키에 대해 사용 가능한 전체 정보 중 일부를 정의한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_key_basic_information"
---

## 공식 설명

> The KEY_BASIC_INFORMATION structure defines a subset of the full information that is available for a registry key.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[KEY_BASIC_INFORMATION.LastWriteTime|LastWriteTime]] — 마지막 기록 시간
- [[KEY_BASIC_INFORMATION.TitleIndex|TitleIndex]] — 제목 인덱스(무시)
- [[KEY_BASIC_INFORMATION.NameLength|NameLength]] — 키 이름 길이
- [[KEY_BASIC_INFORMATION.Name|Name]] — 키 이름

## 출처

- Microsoft Learn: [KEY_BASIC_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_key_basic_information)
