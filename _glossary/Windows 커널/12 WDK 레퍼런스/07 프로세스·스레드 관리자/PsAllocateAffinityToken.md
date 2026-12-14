---
title: "PsAllocateAffinityToken"
ko: "스레드 선호도 토큰 할당"
kind: function
summary: "PsAllocateAffinityToken 함수는 스레드 선호도 토큰을 할당한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Process Manager]]"
related: ["[[PsFreeAffinityToken]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psallocateaffinitytoken"
---

## 공식 설명

> The PsAllocateAffinityToken function allocates a thread affinity token.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 11 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AffinityToken` | out | Supplies a pointer to a buffer which, on success, receives a pointer to the newly allocated affinity token. |  |

## 반환값

Returns an NTSTATUS code.

## 출처

- Microsoft Learn: [PsAllocateAffinityToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psallocateaffinitytoken)
