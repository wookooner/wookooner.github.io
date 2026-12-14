---
title: "KeGetCurrentNodeNumber"
ko: "현재 NUMA 노드 번호 반환"
kind: function
summary: "KeGetCurrentNodeNumber 함수(wdm.h)는 호출자가 실행 중인 논리 프로세서의 NUMA 노드 번호를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetcurrentnodenumber"
---

## 공식 설명

> The KeGetCurrentNodeNumber function (wdm.h) returns the NUMA node number for the logical processor that the caller is running on.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of Windows. |

## 반환값

KeGetCurrentNodeNumber returns the node number.

## 출처

- Microsoft Learn: [KeGetCurrentNodeNumber](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetcurrentnodenumber)
