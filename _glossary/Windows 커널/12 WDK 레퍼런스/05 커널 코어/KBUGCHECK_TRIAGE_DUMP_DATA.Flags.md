---
title: "KBUGCHECK_TRIAGE_DUMP_DATA.Flags"
ko: "콜백 전달 플래그"
kind: field
summary: "콜백에 전달되는 플래그이다. KB_TRIAGE_DUMP_DATA_FLAG_BUGCHECK_ACTIVE(0x00000001)는 버그 체크 중에 콜백이 호출됨을 나타낸다."
defined_in: "KBUGCHECK_TRIAGE_DUMP_DATA의 필드 (wdm.h)"
related: ["[[KBUGCHECK_TRIAGE_DUMP_DATA]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_triage_dump_data"
---

## 공식 설명

> Flags which are passed into the callback. cpp KB_TRIAGE_DUMP_DATA_FLAG_BUGCHECK_ACTIVE 0x00000001 Indicates the callback is invoked during a bugcheck.

- 소속: [[KBUGCHECK_TRIAGE_DUMP_DATA]] (`wdm.h`)

## 출처

- Microsoft Learn: [KBUGCHECK_TRIAGE_DUMP_DATA](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_triage_dump_data)
