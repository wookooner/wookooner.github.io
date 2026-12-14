---
title: "ExSecurePoolValidate"
ko: "보안 풀 유효성 검사"
kind: function
summary: "ExSecurePoolValidate 함수는 제공된 보안 풀이 이전에 생성된 풀이 맞는지 검증한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsecurepoolvalidate"
---

## 공식 설명

> The ExSecurePoolValidate function validates that the secure pool provided is indeed the one previously created.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SecurePoolHandle` | in | Supplies the handle for the heap. |  |
| `Tag` | in | Supplies the pool tag for this allocation. |  |
| `Allocation` | in | Supplies a pointer to the allocation it wants to validate. |  |
| `Cookie` | in | Supplies a cookie value used for identifying this allocation. |  |

## 반환값

A LOGICAL value indicating if validation succeeded.

## 출처

- Microsoft Learn: [ExSecurePoolValidate](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsecurepoolvalidate)
