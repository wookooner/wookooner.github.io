---
title: "KeGetProcessorIndexFromNumber"
ko: "프로세서 번호를 인덱스로 변환"
kind: function
summary: "wdm.h의 KeGetProcessorIndexFromNumber 루틴은 그룹 번호와 그룹 상대 프로세서 번호를 시스템 전체 프로세서 인덱스로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetprocessorindexfromnumber"
---

## 공식 설명

> The KeGetProcessorIndexFromNumber routine in wdm.h converts a group number and a group-relative processor number to a systemwide processor index.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcNumber` | in | A pointer to a caller-allocated PROCESSOR_NUMBER structure that contains a group number and a group-relative processor number. |  |

## 반환값

KeGetProcessorIndexFromNumber returns a systemwide processor index if the call is successful.

## 출처

- Microsoft Learn: [KeGetProcessorIndexFromNumber](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetprocessorindexfromnumber)
