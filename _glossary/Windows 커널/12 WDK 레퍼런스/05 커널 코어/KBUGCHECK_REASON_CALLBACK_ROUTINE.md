---
title: "KBUGCHECK_REASON_CALLBACK_ROUTINE"
ko: "버그 체크 사유 콜백"
kind: function
summary: "시스템이 버그 체크를 발생시킬 때 실행하는 드라이버 구현 콜백 함수이다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[ntoskrnl.exe]]"
related: ["[[KBUGCHECK_ADD_PAGES]]", "[[KeRegisterBugCheckReasonCallback]]", "[[KeDeregisterBugCheckReasonCallback]]", "[[KBUGCHECK_REASON_CALLBACK_RECORD]]", "[[KBUGCHECK_SECONDARY_DUMP_DATA]]", "[[KBUGCHECK_DUMP_IO]]", "[[KBUGCHECK_SECONDARY_DUMP_DATA_EX]]", "[[KBUGCHECK_REMOVE_PAGES]]", "[[KBUGCHECK_TRIAGE_DUMP_DATA]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-kbugcheck_reason_callback_routine"
---

## 공식 설명

> Driver-implemented callback functions that the system executes when it issues a bug check.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at HIGH_LEVEL. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Reason` | in | An enumeration of type KBUGCHECK_CALLBACK_REASON that specifies the reason for the call to the callback routine. |  |
| `Record` | in | A pointer to the KBUGCHECK_REASON_CALLBACK_RECORD structure that the driver supplied when it registered this callback. | [[KBUGCHECK_REASON_CALLBACK_RECORD]], [[KeRegisterBugCheckReasonCallback]] |
| `ReasonSpecificData` | in, out | Pointer to a buffer that contains a structure of type determined by the table below. | [[KBUGCHECK_SECONDARY_DUMP_DATA]], [[KBUGCHECK_DUMP_IO]], [[KBUGCHECK_ADD_PAGES]], [[KBUGCHECK_SECONDARY_DUMP_DATA_EX]], [[KBUGCHECK_REMOVE_PAGES]], [[KBUGCHECK_TRIAGE_DUMP_DATA]] |
| `ReasonSpecificDataLength` | in | Specifies the size, in bytes, of the buffer that the *ReasonSpecificData* parameter points to. |  |

## 출처

- Microsoft Learn: [KBUGCHECK_REASON_CALLBACK_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-kbugcheck_reason_callback_routine)
