---
title: "IoSizeOfIrp"
ko: "IRP 크기 계산"
kind: function
summary: "wdm.h의 IoSizeOfIrp 루틴은 IRP의 스택 위치 수가 주어지면 IRP의 크기를 바이트 단위로 결정한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosizeofirp"
---

## 공식 설명

> The IoSizeOfIrp routine in wdm.h determines the size in bytes for an IRP, given the number of stack locations in the IRP.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `StackSize` | in | Specifies the number of stack locations for the IRP. |  |

## 출처

- Microsoft Learn: [IoSizeOfIrp](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosizeofirp)
