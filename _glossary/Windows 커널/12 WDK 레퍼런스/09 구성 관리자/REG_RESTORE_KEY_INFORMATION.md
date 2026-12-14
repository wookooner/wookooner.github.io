---
title: "REG_RESTORE_KEY_INFORMATION"
ko: "키 복원 정보"
kind: struct
summary: "REG_RESTORE_KEY_INFORMATION 구조체는 곧 복원될 레지스트리 키에 대한 정보를 담는다."
defined_in: "wdm.h"
decl: wdm
module: "[[Configuration Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_restore_key_information"
---

## 공식 설명

> The REG_RESTORE_KEY_INFORMATION structure contains the information for a registry key that is about to be restored.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Available on Windows Vista SP2 and later versions of the Windows operating system. |

## 필드

- [[REG_RESTORE_KEY_INFORMATION.Object|Object]] — 키 객체 포인터
- [[REG_RESTORE_KEY_INFORMATION.FileHandle|FileHandle]] — 복원 원본 파일 핸들
- [[REG_RESTORE_KEY_INFORMATION.Flags|Flags]] — 복원 플래그
- [[REG_RESTORE_KEY_INFORMATION.CallContext|CallContext]] — 호출 컨텍스트
- [[REG_RESTORE_KEY_INFORMATION.ObjectContext|ObjectContext]] — 객체 컨텍스트
- [[REG_RESTORE_KEY_INFORMATION.Reserved|Reserved]] — 예약 멤버

## 출처

- Microsoft Learn: [REG_RESTORE_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_restore_key_information)
