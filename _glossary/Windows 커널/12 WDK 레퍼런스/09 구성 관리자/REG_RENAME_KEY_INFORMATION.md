---
title: "REG_RENAME_KEY_INFORMATION"
ko: "키 이름 변경 정보"
kind: struct
summary: "REG_RENAME_KEY_INFORMATION 구조체는 이름이 곧 변경될 레지스트리 키의 새 이름을 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_rename_key_information"
---

## 공식 설명

> The REG_RENAME_KEY_INFORMATION structure contains the new name for a registry key whose name is about to be changed.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available on Microsoft Windows XP and later versions of the Windows operating system. |

## 필드

- [[REG_RENAME_KEY_INFORMATION.Object|Object]] — 키 객체 포인터
- [[REG_RENAME_KEY_INFORMATION.NewName|NewName]] — 새 키 이름
- [[REG_RENAME_KEY_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_RENAME_KEY_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_RENAME_KEY_INFORMATION.Reserved|Reserved]] — 예약 멤버

## 출처

- Microsoft Learn: [REG_RENAME_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_rename_key_information)
