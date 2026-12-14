---
title: "REG_QUERY_KEY_INFORMATION"
ko: "키 메타데이터 질의 정보"
kind: struct
summary: "REG_QUERY_KEY_INFORMATION 구조체는 키에 대해 곧 질의될 메타데이터를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_query_key_information"
---

## 공식 설명

> The REG_QUERY_KEY_INFORMATION structure describes the metadata that is about to be queried for a key.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available on Microsoft Windows XP and later versions of the Windows operating system. |

## 필드

- [[REG_QUERY_KEY_INFORMATION.Object|Object]] — 키 객체 포인터
- [[REG_QUERY_KEY_INFORMATION.KeyInformationClass|KeyInformationClass]] — 키 정보 클래스
- [[REG_QUERY_KEY_INFORMATION.KeyInformation|KeyInformation]] — 키 정보 버퍼
- [[REG_QUERY_KEY_INFORMATION.Length|Length]] — 버퍼 크기
- [[REG_QUERY_KEY_INFORMATION.ResultLength|ResultLength]] — 결과 길이
- [[REG_QUERY_KEY_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_QUERY_KEY_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_QUERY_KEY_INFORMATION.Reserved|Reserved]] — 예약 멤버

## 출처

- Microsoft Learn: [REG_QUERY_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_query_key_information)
