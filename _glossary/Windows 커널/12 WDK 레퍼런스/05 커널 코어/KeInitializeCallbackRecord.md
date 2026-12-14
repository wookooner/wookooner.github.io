---
title: "KeInitializeCallbackRecord"
ko: "콜백 레코드 초기화"
kind: function
summary: "KeInitializeCallbackRecord에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KBUGCHECK_CALLBACK_RECORD]]", "[[KBUGCHECK_REASON_CALLBACK_RECORD]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializecallbackrecord"
---

## 공식 설명

> Learn more about: KeInitializeCallbackRecord

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CallbackRecord` | in | Pointer to either a KBUGCHECK_CALLBACK_RECORD or a KBUGCHECK_REASON_CALLBACK_RECORD structure. | [[KBUGCHECK_CALLBACK_RECORD]], [[KBUGCHECK_REASON_CALLBACK_RECORD]] |

## 출처

- Microsoft Learn: [KeInitializeCallbackRecord](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializecallbackrecord)
