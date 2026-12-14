---
title: "KEY_WRITE_TIME_INFORMATION"
ko: "키 기록 시간 정보"
kind: struct
summary: "KEY_WRITE_TIME_INFORMATION 구조체는 시스템이 레지스트리 키의 마지막 기록 시간을 설정하는 데 사용한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_key_write_time_information"
---

## 공식 설명

> The KEY_WRITE_TIME_INFORMATION structure is used by the system to set the last write time for a registry key.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available on Microsoft Windows XP and later versions of the Windows operating system. |

## 필드

- [[KEY_WRITE_TIME_INFORMATION.LastWriteTime|LastWriteTime]] — 마지막 기록 시간

## 출처

- Microsoft Learn: [KEY_WRITE_TIME_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_key_write_time_information)
