---
title: "PsFreeAffinityToken"
ko: "선호도 토큰 해제"
kind: function
summary: "PsFreeAffinityToken 함수는 PsAllocateAffinityToken으로 할당한 선호도 토큰을 해제한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Process Manager]]"
related: ["[[PsAllocateAffinityToken]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psfreeaffinitytoken"
---

## 공식 설명

> The PsFreeAffinityToken function frees an affinity token that was allocated by PsAllocateAffinityToken.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 11 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AffinityToken` |  |  |  |

## 출처

- Microsoft Learn: [PsFreeAffinityToken](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psfreeaffinitytoken)
