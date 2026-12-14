---
title: "KBUGCHECK_TRIAGE_DUMP_DATA"
ko: "트리아지 덤프 데이터"
kind: struct
summary: "_KBUGCHECK_TRIAGE_DUMP_DATA 구조체에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KBUGCHECK_REASON_CALLBACK_ROUTINE]]", "[[KeAddTriageDumpDataBlock]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_triage_dump_data"
---

## 공식 설명

> Learn more about: _KBUGCHECK_TRIAGE_DUMP_DATA structure

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[KBUGCHECK_TRIAGE_DUMP_DATA.DataArray|DataArray]] — 트리아지 덤프 데이터 포인터
- [[KBUGCHECK_TRIAGE_DUMP_DATA.Flags|Flags]] — 콜백 전달 플래그
- [[KBUGCHECK_TRIAGE_DUMP_DATA.MaxVirtMemSize|MaxVirtMemSize]] — 추가 가능한 최대 가상 메모리
- [[KBUGCHECK_TRIAGE_DUMP_DATA.BugCheckCode|BugCheckCode]] — 버그 체크 코드
- [[KBUGCHECK_TRIAGE_DUMP_DATA.BugCheckParameter1|BugCheckParameter1]] — 버그 체크 매개변수 1
- [[KBUGCHECK_TRIAGE_DUMP_DATA.BugCheckParameter2|BugCheckParameter2]] — 버그 체크 매개변수 2
- [[KBUGCHECK_TRIAGE_DUMP_DATA.BugCheckParameter3|BugCheckParameter3]] — 버그 체크 매개변수 3
- [[KBUGCHECK_TRIAGE_DUMP_DATA.BugCheckParameter4|BugCheckParameter4]] — 버그 체크 매개변수 4

## 출처

- Microsoft Learn: [KBUGCHECK_TRIAGE_DUMP_DATA](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_triage_dump_data)
