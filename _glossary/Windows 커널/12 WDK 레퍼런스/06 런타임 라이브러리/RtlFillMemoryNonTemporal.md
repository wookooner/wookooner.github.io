---
title: "RtlFillMemoryNonTemporal"
ko: "비임시 이동으로 메모리 채우기"
kind: function
summary: "이 함수는 캐시를 오염시키지 않는 non-temporal 이동을 사용해 메모리 블록을 지정한 채움 값으로 채운다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlFillMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfillmemorynontemporal"
---

## 공식 설명

> This function fills a block of memory with the specified fill value using non-temporal moves that do not pollute the cache.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` |  |  |  |
| `Length` |  |  |  |
| `Value` |  |  |  |

## 반환값

This function returns NTSYSAPI VOID.

## 출처

- Microsoft Learn: [RtlFillMemoryNonTemporal](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlfillmemorynontemporal)
