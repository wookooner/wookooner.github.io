---
title: "REG_SET_VALUE_KEY_INFORMATION"
ko: "값 항목 설정 정보"
kind: struct
summary: "REG_SET_VALUE_INFORMATION 구조체는 레지스트리 키 값 항목의 새 설정을 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_set_value_key_information"
---

## 공식 설명

> The REG_SET_VALUE_INFORMATION structure describes a new setting for a registry key's value entry.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available on Microsoft Windows XP and later versions of the Windows operating system. |

## 필드

- [[REG_SET_VALUE_KEY_INFORMATION.Object|Object]] — 키 객체 포인터
- [[REG_SET_VALUE_KEY_INFORMATION.ValueName|ValueName]] — 변경할 값 이름
- [[REG_SET_VALUE_KEY_INFORMATION.TitleIndex|TitleIndex]] — 제목 인덱스(예약)
- [[REG_SET_VALUE_KEY_INFORMATION.Type|Type]] — 데이터 형식
- [[REG_SET_VALUE_KEY_INFORMATION.Data|Data]] — 데이터 버퍼
- [[REG_SET_VALUE_KEY_INFORMATION.DataSize|DataSize]] — 데이터 크기
- [[REG_SET_VALUE_KEY_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_SET_VALUE_KEY_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_SET_VALUE_KEY_INFORMATION.Reserved|Reserved]] — 예약 멤버

## 출처

- Microsoft Learn: [REG_SET_VALUE_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_set_value_key_information)
