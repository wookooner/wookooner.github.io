---
title: "PsRevertToUserMultipleGroupAffinityThread"
ko: "스레드 이전 멀티 그룹 선호도 복원"
kind: function
summary: "PsRevertToUserMultipleGroupAffinityThread 함수는 지정한 선호도 토큰이 나타내는 이전 선호도로 현재 스레드를 되돌린다."
defined_in: "wdm.h"
decl: wdm
module: "[[Process Manager]]"
related: ["[[PsSetSystemMultipleGroupAffinityThread]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psreverttousermultiplegroupaffinitythread"
---

## 공식 설명

> The PsRevertToUserMultipleGroupAffinityThread function reverts the current thread to its previous affinity as indicated by the given affinity token.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 11 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AffinityToken` | in | Supplies a pointer to an affinity token. |  |

## 출처

- Microsoft Learn: [PsRevertToUserMultipleGroupAffinityThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-psreverttousermultiplegroupaffinitythread)
