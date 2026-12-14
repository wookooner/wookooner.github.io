---
title: "KeQueryTickCount"
ko: "부팅 후 틱 카운트 조회"
kind: function
summary: "KeQueryTickCount 루틴이 시스템 부팅 이후 발생한 인터벌 타이머 인터럽트 횟수를 유지하는 방법을 알아본다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerytickcount"
---

## 공식 설명

> Learn how the KeQueryTickCount routine maintains a count of the interval timer interrupts that have occurred since the system was booted.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CurrentCount` | out | Pointer to the LARGE_INTEGER tick count value on return from KeQueryTickCount. |  |

## 출처

- Microsoft Learn: [KeQueryTickCount](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerytickcount)
