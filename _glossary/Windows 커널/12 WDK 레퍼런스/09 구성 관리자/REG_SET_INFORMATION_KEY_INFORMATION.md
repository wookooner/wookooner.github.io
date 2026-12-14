---
title: "REG_SET_INFORMATION_KEY_INFORMATION"
ko: "키 메타데이터 설정 정보"
kind: struct
summary: "REG_SET_INFORMATION_KEY_INFORMATION 구조체는 키 메타데이터의 새 설정을 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_set_information_key_information"
---

## 공식 설명

> The REG_SET_INFORMATION_KEY_INFORMATION structure describes a new setting for a key's metadata.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[REG_SET_INFORMATION_KEY_INFORMATION.Object|Object]] — 키 객체 포인터
- [[REG_SET_INFORMATION_KEY_INFORMATION.KeySetInformationClass|KeySetInformationClass]] — 키 설정 정보 클래스
- [[REG_SET_INFORMATION_KEY_INFORMATION.KeySetInformation|KeySetInformation]] — 키 설정 정보 버퍼
- [[REG_SET_INFORMATION_KEY_INFORMATION.KeySetInformationLength|KeySetInformationLength]] — 설정 정보 버퍼 크기
- [[REG_SET_INFORMATION_KEY_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_SET_INFORMATION_KEY_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_SET_INFORMATION_KEY_INFORMATION.Reserved|Reserved]] — 예약 멤버

## 출처

- Microsoft Learn: [REG_SET_INFORMATION_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_set_information_key_information)
