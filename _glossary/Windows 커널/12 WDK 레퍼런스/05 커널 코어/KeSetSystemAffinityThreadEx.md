---
title: "KeSetSystemAffinityThreadEx"
ko: "현재 스레드 시스템 선호도 설정(Ex)"
kind: function
summary: "KeSetSystemAffinityThreadEx 루틴은 현재 스레드의 시스템 선호도를 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetsystemaffinitythreadex"
---

## 공식 설명

> The KeSetSystemAffinityThreadEx routine sets the system affinity of the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Vista and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Affinity` | in | A KAFFINITY-typed variable that specifies the new system affinity of the current thread. |  |

## 반환값

KeSetSystemAffinityThreadEx returns either the previous system affinity of the current thread, or zero to indicate that there was no previous system affinity.

## 출처

- Microsoft Learn: [KeSetSystemAffinityThreadEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kesetsystemaffinitythreadex)
