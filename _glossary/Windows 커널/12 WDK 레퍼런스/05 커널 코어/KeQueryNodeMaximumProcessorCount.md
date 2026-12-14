---
title: "KeQueryNodeMaximumProcessorCount"
ko: "노드 최대 프로세서 수 반환"
kind: function
summary: "KeQueryNodeMaximumProcessorCount 루틴이 NUMA(non-uniform memory access) 멀티프로세서 시스템의 지정한 노드가 가질 수 있는 최대 논리 프로세서 수를 반환하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerynodemaximumprocessorcount"
---

## 공식 설명

> Learn how the KeQueryNodeMaximumProcessorCount routine returns the maximum number of logical processors that a specified node in a non-uniform memory access (NUMA) multiprocessor system can contain.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `NodeNumber` | in | The node number. |  |

## 반환값

KeQueryNodeMaximumProcessorCount returns the maximum number of logical processors.

## 출처

- Microsoft Learn: [KeQueryNodeMaximumProcessorCount](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerynodemaximumprocessorcount)
