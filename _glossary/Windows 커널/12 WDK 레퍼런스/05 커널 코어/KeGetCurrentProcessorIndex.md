---
title: "KeGetCurrentProcessorIndex"
ko: "현재 프로세서 인덱스 반환"
kind: function
summary: "KeGetCurrentProcessorIndex는 호출자가 실행 중인 프로세서의 인덱스를 반환한다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeQueryActiveProcessorCount]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetcurrentprocessorindex"
---

## 공식 설명

> KeGetCurrentProcessorIndex returns the index of the processor that the caller is running on.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 반환값

KeGetCurrentProcessorIndex returns the system wide index of the logical processor the caller is running on.

## 출처

- Microsoft Learn: [KeGetCurrentProcessorIndex](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kegetcurrentprocessorindex)
