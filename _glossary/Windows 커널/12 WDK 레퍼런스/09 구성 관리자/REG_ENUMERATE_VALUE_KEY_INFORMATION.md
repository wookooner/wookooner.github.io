---
title: "REG_ENUMERATE_VALUE_KEY_INFORMATION"
ko: "값 항목 열거 정보"
kind: struct
summary: "REG_ENUMERATE_VALUE_KEY_INFORMATION 구조체는 값 항목이 열거되고 있는 키의 값 항목 하나를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_enumerate_value_key_information"
---

## 공식 설명

> The REG_ENUMERATE_VALUE_KEY_INFORMATION structure describes one value entry of a key whose value entries are being enumerated.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available on Microsoft Windows XP and later versions of the Windows operating system. |

## 필드

- [[REG_ENUMERATE_VALUE_KEY_INFORMATION.Object|Object]] — 키 객체 포인터
- [[REG_ENUMERATE_VALUE_KEY_INFORMATION.Index|Index]] — 항목 인덱스
- [[REG_ENUMERATE_VALUE_KEY_INFORMATION.KeyValueInformationClass|KeyValueInformationClass]] — 값 정보 클래스
- [[REG_ENUMERATE_VALUE_KEY_INFORMATION.KeyValueInformation|KeyValueInformation]] — 값 정보 버퍼
- [[REG_ENUMERATE_VALUE_KEY_INFORMATION.Length|Length]] — 버퍼 크기
- [[REG_ENUMERATE_VALUE_KEY_INFORMATION.ResultLength|ResultLength]] — 결과 길이
- [[REG_ENUMERATE_VALUE_KEY_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_ENUMERATE_VALUE_KEY_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_ENUMERATE_VALUE_KEY_INFORMATION.Reserved|Reserved]] — 예약 멤버

## 출처

- Microsoft Learn: [REG_ENUMERATE_VALUE_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_enumerate_value_key_information)
