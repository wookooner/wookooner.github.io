---
title: "KeInitializeTriageDumpDataArray"
ko: "트리아지 덤프 배열 초기화"
kind: function
summary: "트리아지 덤프 데이터 블록 배열을 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeAddTriageDumpDataBlock]]", "[[KBUGCHECK_REASON_CALLBACK_ROUTINE]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializetriagedumpdataarray"
---

## 공식 설명

> Initializes a triage dump data block array.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1803 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `KtriageDumpDataArray` |  |  |  |
| `Size` |  |  |  |

## 반환값

This function returns NTSTATUS.

## 출처

- Microsoft Learn: [KeInitializeTriageDumpDataArray](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializetriagedumpdataarray)
