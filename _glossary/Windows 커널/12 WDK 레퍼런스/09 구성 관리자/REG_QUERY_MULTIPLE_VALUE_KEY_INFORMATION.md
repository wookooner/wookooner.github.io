---
title: "REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION"
ko: "다중 값 질의 정보"
kind: struct
summary: "REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION 구조체는 키에 대해 가져오고 있는 여러 값 항목을 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_query_multiple_value_key_information"
---

## 공식 설명

> The REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION structure describes the multiple value entries that are being retrieved for a key.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available on Microsoft Windows XP and later versions of the Windows operating system. |

## 필드

- [[REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION.Object|Object]] — 키 객체 포인터
- [[REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION.ValueEntries|ValueEntries]] — 값 항목 배열
- [[REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION.EntryCount|EntryCount]] — 항목 수
- [[REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION.ValueBuffer|ValueBuffer]] — 값 데이터 버퍼
- [[REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION.BufferLength|BufferLength]] — 버퍼 길이
- [[REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION.RequiredBufferLength|RequiredBufferLength]] — 필요 버퍼 길이
- [[REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION.Reserved|Reserved]] — 예약 멤버

## 출처

- Microsoft Learn: [REG_QUERY_MULTIPLE_VALUE_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_query_multiple_value_key_information)
