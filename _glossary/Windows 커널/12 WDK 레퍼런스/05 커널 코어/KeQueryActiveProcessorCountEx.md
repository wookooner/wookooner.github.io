---
title: "KeQueryActiveProcessorCountEx"
ko: "그룹별 활성 프로세서 수 반환"
kind: function
summary: "KeQueryActiveProcessorCountEx 루틴이 멀티프로세서 시스템의 지정한 그룹 또는 시스템 전체의 활성 논리 프로세서 수를 반환하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryactiveprocessorcountex"
---

## 공식 설명

> Learn how the KeQueryActiveProcessorCountEx routine returns the number of active logical processors in a specified group in a multiprocessor system or in the entire system.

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

KeQueryActiveProcessorCountEx returns the number of active logical processors in the group.

## 출처

- Microsoft Learn: [KeQueryActiveProcessorCountEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryactiveprocessorcountex)
