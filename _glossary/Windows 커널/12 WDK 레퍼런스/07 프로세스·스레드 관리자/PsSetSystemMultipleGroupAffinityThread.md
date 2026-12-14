---
title: "PsSetSystemMultipleGroupAffinityThread"
ko: "스레드 멀티 그룹 선호도 설정"
kind: function
summary: "PsSetSystemMultipleGroupAffinityThread 함수는 현재 스레드의 멀티 그룹 시스템 선호도를 설정한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Process Manager]]"
related: ["[[PsAllocateAffinityToken]]", "[[PsRevertToUserMultipleGroupAffinityThread]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-pssetsystemmultiplegroupaffinitythread"
---

## 공식 설명

> The PsSetSystemMultipleGroupAffinityThread function sets the multi-group system affinity of the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 11 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `GroupAffinities` | in | Supplies a pointer to an array of group affinity structures, which describe the new system affinity of the current thread. |  |
| `GroupCount` | in | Supplies the number of elements in the group affinity array. |  |
| `AffinityToken` | in, out | Supplies a pointer to an affinity token structure which must be returned by PsAllocateAffinityToken. | [[PsAllocateAffinityToken]], [[PsRevertToUserMultipleGroupAffinityThread]] |

## 반환값

Returns an NTSTATUS code.

## 출처

- Microsoft Learn: [PsSetSystemMultipleGroupAffinityThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-pssetsystemmultiplegroupaffinitythread)
