---
title: "ExDestroyPool"
ko: "풀 인스턴스 제거"
kind: function
summary: "이전에 생성한 풀 인스턴스를 제거한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExCreatePool]]", "[[ExAllocatePool2]]", "[[ExFreePool2]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exdestroypool"
---

## 공식 설명

> Destroys a previously created pool instance.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PoolHandle` | in |  |  |

## 반환값

None.

## 출처

- Microsoft Learn: [ExDestroyPool](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exdestroypool)
