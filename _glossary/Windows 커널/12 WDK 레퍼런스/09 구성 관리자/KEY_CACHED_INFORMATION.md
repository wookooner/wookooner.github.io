---
title: "KEY_CACHED_INFORMATION"
ko: "키 캐시 정보"
kind: struct
summary: "KEY_CACHED_INFORMATION 구조체는 레지스트리 키 또는 하위 키에 대해 사용 가능한 캐시된 정보를 담는다."
defined_in: "ntddk.h"
decl: ntddk
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_key_cached_information"
---

## 공식 설명

> The KEY_CACHED_INFORMATION structure holds the cached information available for a registry key or subkey.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| 최소 지원 | Available in Windows Vista and later versions of the Windows operating system. |

## 필드

- [[KEY_CACHED_INFORMATION.LastWriteTime|LastWriteTime]] — 마지막 기록 시간
- [[KEY_CACHED_INFORMATION.TitleIndex|TitleIndex]] — 제목 인덱스(무시)
- [[KEY_CACHED_INFORMATION.SubKeys|SubKeys]] — 하위 키 수
- [[KEY_CACHED_INFORMATION.MaxNameLen|MaxNameLen]] — 최대 하위 키 이름 길이
- [[KEY_CACHED_INFORMATION.Values|Values]] — 값 항목 수
- [[KEY_CACHED_INFORMATION.MaxValueNameLen|MaxValueNameLen]] — 최대 값 이름 길이
- [[KEY_CACHED_INFORMATION.MaxValueDataLen|MaxValueDataLen]] — 최대 값 데이터 길이
- [[KEY_CACHED_INFORMATION.NameLength|NameLength]] — 키 이름 길이

## 출처

- Microsoft Learn: [KEY_CACHED_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_key_cached_information)
