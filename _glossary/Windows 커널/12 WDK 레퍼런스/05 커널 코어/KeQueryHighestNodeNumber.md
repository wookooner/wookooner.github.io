---
title: "KeQueryHighestNodeNumber"
ko: "최대 NUMA 노드 번호 반환"
kind: function
summary: "KeQueryHighestNodeNumber 루틴이 NUMA(non-uniform memory access) 아키텍처 멀티프로세서 시스템에서 가장 높은 노드 번호를 반환하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryhighestnodenumber"
---

## 공식 설명

> Learn how the KeQueryHighestNodeNumber routine returns the highest node number in a multiprocessor system that has a non-uniform memory access (NUMA) architecture.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 반환값

KeQueryHighestNodeNumber returns the highest node number.

## 출처

- Microsoft Learn: [KeQueryHighestNodeNumber](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequeryhighestnodenumber)
