---
title: "KBUGCHECK_REASON_CALLBACK_RECORD"
ko: "버그 체크 이유 콜백 레코드"
kind: struct
summary: "KBUGCHECK_REASON_CALLBACK_RECORD 구조체에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_reason_callback_record"
---

## 공식 설명

> Learn more about: KBUGCHECK_REASON_CALLBACK_RECORD structure

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[KBUGCHECK_REASON_CALLBACK_RECORD.Entry|Entry]] — 항목
- [[KBUGCHECK_REASON_CALLBACK_RECORD.CallbackRoutine|CallbackRoutine]] — 콜백 루틴
- [[KBUGCHECK_REASON_CALLBACK_RECORD.Component|Component]] — 구성 요소
- [[KBUGCHECK_REASON_CALLBACK_RECORD.Checksum|Checksum]] — 체크섬
- [[KBUGCHECK_REASON_CALLBACK_RECORD.Reason|Reason]] — 이유
- [[KBUGCHECK_REASON_CALLBACK_RECORD.State|State]] — 콜백 레코드 상태

## 출처

- Microsoft Learn: [KBUGCHECK_REASON_CALLBACK_RECORD](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_reason_callback_record)
