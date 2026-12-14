---
title: "KeQueryGroupAffinity"
ko: "그룹 활성 프로세서 선호도 반환"
kind: function
summary: "KeQueryGroupAffinity 루틴이 멀티프로세서 시스템의 지정한 그룹에서 활성 논리 프로세서를 식별하는 선호도 마스크를 반환하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerygroupaffinity"
---

## 공식 설명

> Learn how the KeQueryGroupAffinity routine returns an affinity mask that identifies the active logical processors in a specified group in a multiprocessor system.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `GroupNumber` | in | The group number. |  |

## 반환값

KeQueryGroupAffinity returns a KAFFINITY value that identifies the active logical processors in the specified group.

## 출처

- Microsoft Learn: [KeQueryGroupAffinity](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerygroupaffinity)
