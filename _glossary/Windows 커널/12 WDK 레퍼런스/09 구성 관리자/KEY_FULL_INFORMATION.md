---
title: "KEY_FULL_INFORMATION"
ko: "키 전체 정보"
kind: struct
summary: "KEY_FULL_INFORMATION 구조체는 하위 키에 대한 정보와 하위 키 이름 및 값 항목의 최대 길이를 포함하여 레지스트리 키에 대해 사용 가능한 정보를 정의한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_key_full_information"
---

## 공식 설명

> The KEY_FULL_INFORMATION structure defines the information available for a registry key, including information about its subkeys and the maximum length for their names and value entries.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[KEY_FULL_INFORMATION.LastWriteTime|LastWriteTime]] — 마지막 기록 시간
- [[KEY_FULL_INFORMATION.TitleIndex|TitleIndex]] — 제목 인덱스(무시)
- [[KEY_FULL_INFORMATION.ClassOffset|ClassOffset]] — 클래스 오프셋
- [[KEY_FULL_INFORMATION.ClassLength|ClassLength]] — 클래스 이름 길이
- [[KEY_FULL_INFORMATION.SubKeys|SubKeys]] — 하위 키 수
- [[KEY_FULL_INFORMATION.MaxNameLen|MaxNameLen]] — 최대 하위 키 이름 길이
- [[KEY_FULL_INFORMATION.MaxClassLen|MaxClassLen]] — 최대 클래스 이름 길이
- [[KEY_FULL_INFORMATION.Values|Values]] — 값 항목 수
- [[KEY_FULL_INFORMATION.MaxValueNameLen|MaxValueNameLen]] — 최대 값 이름 길이
- [[KEY_FULL_INFORMATION.MaxValueDataLen|MaxValueDataLen]] — 최대 값 데이터 길이
- [[KEY_FULL_INFORMATION.Class|Class]] — 키 클래스 이름

## 출처

- Microsoft Learn: [KEY_FULL_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_key_full_information)
