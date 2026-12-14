---
title: "KTRIAGE_DUMP_DATA_ARRAY"
ko: "트리아지 덤프 데이터 배열"
kind: struct
summary: "_KTRIAGE_DUMP_DATA_ARRAY 구조체에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KBUGCHECK_REASON_CALLBACK_ROUTINE]]", "[[KeInitializeTriageDumpDataArray]]", "[[KeAddTriageDumpDataBlock]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ktriage_dump_data_array"
---

## 공식 설명

> Learn more about: _KTRIAGE_DUMP_DATA_ARRAY structure

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 10, version 1803 |

## 필드

- [[KTRIAGE_DUMP_DATA_ARRAY.List|List]] — 추가할 항목 LIST_ENTRY
- [[KTRIAGE_DUMP_DATA_ARRAY.NumBlocksUsed|NumBlocksUsed]] — 사용 중인 블록 수
- [[KTRIAGE_DUMP_DATA_ARRAY.NumBlocksTotal|NumBlocksTotal]] — 전체 블록 수
- [[KTRIAGE_DUMP_DATA_ARRAY.DataSize|DataSize]] — 데이터 크기
- [[KTRIAGE_DUMP_DATA_ARRAY.MaxDataSize|MaxDataSize]] — 최대 데이터 크기
- [[KTRIAGE_DUMP_DATA_ARRAY.ComponentNameBufferLength|ComponentNameBufferLength]] — 구성 요소 이름 버퍼 길이
- [[KTRIAGE_DUMP_DATA_ARRAY.ComponentName|ComponentName]] — 구성 요소 이름
- [[KTRIAGE_DUMP_DATA_ARRAY.Blocks|Blocks]] — 블록

## 출처

- Microsoft Learn: [KTRIAGE_DUMP_DATA_ARRAY](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_ktriage_dump_data_array)
