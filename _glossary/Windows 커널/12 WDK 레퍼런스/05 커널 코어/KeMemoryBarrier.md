---
title: "KeMemoryBarrier"
ko: "메모리 배리어 생성"
kind: function
summary: "KeMemoryBarrier 루틴은 코드의 해당 위치에 컴파일러와 프로세서가 어떤 연산도 넘나들어 옮길 수 없는 배리어를 만든다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kememorybarrier"
---

## 공식 설명

> The KeMemoryBarrier routine creates a barrier at its position in the code&#8212;across which the compiler and the processor cannot move any operations.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |

## 출처

- Microsoft Learn: [KeMemoryBarrier](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kememorybarrier)
