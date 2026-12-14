---
title: "KeGetProcessorNumberFromIndex"
ko: "프로세서 인덱스를 번호로 변환"
kind: function
summary: "wdm.h의 KeGetProcessorNumberFromIndex 루틴은 시스템 전체 프로세서 인덱스를 그룹 번호와 그룹 상대 프로세서 번호로 변환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeGetProcessorIndexFromNumber]]", "[[KeQueryActiveProcessorCountEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetprocessornumberfromindex"
---

## 공식 설명

> The KeGetProcessorNumberFromIndex routine in wdm.h converts a systemwide processor index to a group number and a group-relative processor number.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ProcIndex` | in | A systemwide processor index. |  |
| `ProcNumber` | out | A pointer to a caller-allocated PROCESSOR_NUMBER structure into which the routine writes the group number and group-relative processor number of the processor that is identified by *ProcIndex*. |  |

## 반환값

KeGetProcessorNumberFromIndex returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [KeGetProcessorNumberFromIndex](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetprocessornumberfromindex)
