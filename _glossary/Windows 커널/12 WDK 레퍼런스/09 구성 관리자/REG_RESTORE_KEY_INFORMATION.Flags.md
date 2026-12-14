---
title: "REG_RESTORE_KEY_INFORMATION.Flags"
ko: "복원 플래그"
kind: field
summary: "REG_FORCE_RESTORE(0x00000008L)를 지정하면, hKey 매개변수가 가리키는 레지스트리 계층 위치 또는 그 아래에 열린 핸들이 있더라도 복원 작업이 실행된다."
defined_in: "REG_RESTORE_KEY_INFORMATION의 필드 (wdm.h)"
related: ["[[REG_RESTORE_KEY_INFORMATION]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_restore_key_information"
---

## 공식 설명

> REG_FORCE_RESTORE 0x00000008L If specified, the restore operation is executed even if open handles exist at or beneath the location in the registry hierarchy to which the hKey parameter points.

- 소속: [[REG_RESTORE_KEY_INFORMATION]] (`wdm.h`)

## 출처

- Microsoft Learn: [REG_RESTORE_KEY_INFORMATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_reg_restore_key_information)
