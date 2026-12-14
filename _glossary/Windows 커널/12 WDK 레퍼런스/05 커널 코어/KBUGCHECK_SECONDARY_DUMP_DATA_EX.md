---
title: "KBUGCHECK_SECONDARY_DUMP_DATA_EX"
ko: "보조 덤프 데이터(확장)"
kind: struct
summary: "_KBUGCHECK_SECONDARY_DUMP_DATA_EX 구조체에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KBUGCHECK_REASON_CALLBACK_ROUTINE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_secondary_dump_data_ex"
---

## 공식 설명

> Learn more about: _KBUGCHECK_SECONDARY_DUMP_DATA_EX structure

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 필드

- [[KBUGCHECK_SECONDARY_DUMP_DATA_EX.InBuffer|InBuffer]] — 시스템 할당 입력 버퍼
- [[KBUGCHECK_SECONDARY_DUMP_DATA_EX.InBufferLength|InBufferLength]] — 입력 버퍼 크기
- [[KBUGCHECK_SECONDARY_DUMP_DATA_EX.MaximumAllowed|MaximumAllowed]] — 최대 기록 허용량
- [[KBUGCHECK_SECONDARY_DUMP_DATA_EX.Guid|Guid]] — 덤프 데이터 GUID
- [[KBUGCHECK_SECONDARY_DUMP_DATA_EX.OutBuffer|OutBuffer]] — 출력 버퍼
- [[KBUGCHECK_SECONDARY_DUMP_DATA_EX.OutBufferLength|OutBufferLength]] — 출력 버퍼 크기
- [[KBUGCHECK_SECONDARY_DUMP_DATA_EX.Context|Context]] — 콜백 전용 컨텍스트
- [[KBUGCHECK_SECONDARY_DUMP_DATA_EX.Flags|Flags]] — 페이지 추가 요청 플래그
- [[KBUGCHECK_SECONDARY_DUMP_DATA_EX.DumpType|DumpType]] — 덤프 유형
- [[KBUGCHECK_SECONDARY_DUMP_DATA_EX.BugCheckCode|BugCheckCode]] — 버그 체크 코드
- [[KBUGCHECK_SECONDARY_DUMP_DATA_EX.BugCheckParameter1|BugCheckParameter1]] — 버그 체크 매개변수 1
- [[KBUGCHECK_SECONDARY_DUMP_DATA_EX.BugCheckParameter2|BugCheckParameter2]] — 버그 체크 매개변수 2
- [[KBUGCHECK_SECONDARY_DUMP_DATA_EX.BugCheckParameter3|BugCheckParameter3]] — 버그 체크 매개변수 3
- [[KBUGCHECK_SECONDARY_DUMP_DATA_EX.BugCheckParameter4|BugCheckParameter4]] — 버그 체크 매개변수 4

## 출처

- Microsoft Learn: [KBUGCHECK_SECONDARY_DUMP_DATA_EX](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_kbugcheck_secondary_dump_data_ex)
