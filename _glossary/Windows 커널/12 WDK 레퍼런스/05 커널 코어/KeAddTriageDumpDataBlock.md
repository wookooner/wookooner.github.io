---
title: "KeAddTriageDumpDataBlock"
ko: "트리아지 덤프 데이터 블록 추가"
kind: function
summary: "트리아지 덤프 데이터 블록을 트리아지 덤프 데이터 블록 배열에 추가한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KBUGCHECK_REASON_CALLBACK_ROUTINE]]", "[[KeInitializeTriageDumpDataArray]]", "[[KTRIAGE_DUMP_DATA_ARRAY]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keaddtriagedumpdatablock"
---

## 공식 설명

> Adds a triage dump data block to a triage dump data block array.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1803 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KtriageDumpDataArray` | _Inout_ | A pointer to a KTRIAGE_DUMP_DATA_ARRAY structure that is the data block array. | [[KTRIAGE_DUMP_DATA_ARRAY]] |
| `Address` | _In_ |  |  |
| `Size` | _In_ | The size of the data block, in bytes. |  |

## 반환값

Returns STATUS_SUCCESS if the data block was successfully added.

## 출처

- Microsoft Learn: [KeAddTriageDumpDataBlock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keaddtriagedumpdatablock)
