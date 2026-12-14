---
title: "REG_KEY_HANDLE_CLOSE_INFORMATION"
ko: "키 핸들 닫기 정보"
kind: struct
summary: "REG_KEY_HANDLE_CLOSE_INFORMATION 구조체는 핸들이 곧 닫힐 레지스트리 키에 대한 정보를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_key_handle_close_information"
---

## 공식 설명

> The REG_KEY_HANDLE_CLOSE_INFORMATION structure contains information about a registry key whose handle is about to be closed.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available on Microsoft Windows XP and later versions of the Windows operating system. |

## 필드

- [[REG_KEY_HANDLE_CLOSE_INFORMATION.Object|Object]] — 키 객체 포인터
- [[REG_KEY_HANDLE_CLOSE_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_KEY_HANDLE_CLOSE_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_KEY_HANDLE_CLOSE_INFORMATION.Reserved|Reserved]] — 예약 멤버

## 출처

- Microsoft Learn: [REG_KEY_HANDLE_CLOSE_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_key_handle_close_information)
