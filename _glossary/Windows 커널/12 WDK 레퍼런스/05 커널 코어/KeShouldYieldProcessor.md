---
title: "KeShouldYieldProcessor"
ko: "프로세서 양보 여부 확인"
kind: function
summary: "KeShouldYieldProcessor 함수에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keshouldyieldprocessor"
---

## 공식 설명

> Learn more about: KeShouldYieldProcessor function

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL |

## 반환값

Returns TRUE if the caller should lower IRQL to below DISPATCH_LEVEL.

## 출처

- Microsoft Learn: [KeShouldYieldProcessor](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keshouldyieldprocessor)
