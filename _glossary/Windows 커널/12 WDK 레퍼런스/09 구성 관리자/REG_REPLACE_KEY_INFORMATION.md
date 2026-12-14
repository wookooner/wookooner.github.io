---
title: "REG_REPLACE_KEY_INFORMATION"
ko: "키 교체 정보"
kind: struct
summary: "REG_REPLACE_KEY_INFORMATION 구조체는 키에 대해 곧 교체될 메타데이터를 설명한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_replace_key_information"
---

## 공식 설명

> The REG_REPLACE_KEY_INFORMATION structure describes the metadata that is about to be replaced for a key.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available on Windows Vista SP2 and later versions of the Windows operating system. |

## 필드

- [[REG_REPLACE_KEY_INFORMATION.Object|Object]] — 키 객체 포인터
- [[REG_REPLACE_KEY_INFORMATION.OldFileName|OldFileName]] — 백업 파일 이름
- [[REG_REPLACE_KEY_INFORMATION.NewFileName|NewFileName]] — 새 정보 파일 이름
- [[REG_REPLACE_KEY_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_REPLACE_KEY_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_REPLACE_KEY_INFORMATION.Reserved|Reserved]] — 예약 멤버

## 출처

- Microsoft Learn: [REG_REPLACE_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_replace_key_information)
