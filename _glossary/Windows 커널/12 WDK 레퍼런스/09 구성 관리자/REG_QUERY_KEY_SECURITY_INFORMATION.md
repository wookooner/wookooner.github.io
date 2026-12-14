---
title: "REG_QUERY_KEY_SECURITY_INFORMATION"
ko: "키 보안 정보 질의"
kind: struct
summary: "REG_QUERY_KEY_SECURITY_INFORMATION 구조체는 레지스트리 키 객체의 보안 정보를 받는다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_query_key_security_information"
---

## 공식 설명

> The REG_QUERY_KEY_SECURITY_INFORMATION structure receives security information for a registry key object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available on Windows Vista and later versions of the Windows operating system. |

## 필드

- [[REG_QUERY_KEY_SECURITY_INFORMATION.Object|Object]] — 키 객체 포인터
- [[REG_QUERY_KEY_SECURITY_INFORMATION.SecurityInformation|SecurityInformation]] — 보안 정보 종류
- [[REG_QUERY_KEY_SECURITY_INFORMATION.SecurityDescriptor|SecurityDescriptor]] — 보안 설명자
- [[REG_QUERY_KEY_SECURITY_INFORMATION.Length|Length]] — 보안 설명자 길이
- [[REG_QUERY_KEY_SECURITY_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_QUERY_KEY_SECURITY_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_QUERY_KEY_SECURITY_INFORMATION.Reserved|Reserved]] — 예약 멤버

## 출처

- Microsoft Learn: [REG_QUERY_KEY_SECURITY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_query_key_security_information)
