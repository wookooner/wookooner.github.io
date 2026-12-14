---
title: "KEY_VALUE_BASIC_INFORMATION.Type"
ko: "값 데이터 형식"
kind: field
summary: "레지스트리 키에 있는 값 항목의 시스템 정의 형식을 지정하며, 다음 중 하나이다: REG_BINARY는 임의 형태의 이진 데이터, REG_DWORD는 4바이트 숫자 값, REG_DWORD_LITTLE_ENDIAN은 최하위 바이트가 가장 낮은 주소에 있는 4바이트 숫자 값, REG_DWORD_BIG_ENDIAN은 최하위 바이트가 가장 높은 주소에 있는 4바이트 숫자 값이다(원문은 이후 목록이 잘려 있다)."
defined_in: "KEY_VALUE_BASIC_INFORMATION의 필드 (wdm.h)"
related: ["[[KEY_VALUE_BASIC_INFORMATION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_key_value_basic_information"
---

## 공식 설명

> Specifies the system-defined type for the value entry in the registry key, which is one of the following: REG_XXX type Value REG_BINARY Binary data in any form REG_DWORD A 4-byte numerical value REG_DWORD_LITTLE_ENDIAN A 4-byte numerical value whose least significant byte is at the lowest address REG_DWORD_BIG_ENDIAN A 4-byte numerical value whose least significant byte is at the highest address R

- 소속: [[KEY_VALUE_BASIC_INFORMATION]] (`wdm.h`)

## 출처

- Microsoft Learn: [KEY_VALUE_BASIC_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_key_value_basic_information)
