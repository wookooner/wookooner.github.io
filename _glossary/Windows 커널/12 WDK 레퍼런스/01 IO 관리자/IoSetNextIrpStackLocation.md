---
title: "IoSetNextIrpStackLocation"
ko: "다음 IRP 스택 위치 설정"
kind: function
summary: "IoSetNextIrpStackLocation 루틴은 드라이버가 할당한 IRP의 스택 위치를 호출자의 스택 위치로 설정한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetnextirpstacklocation"
---

## 공식 설명

> The IoSetNextIrpStackLocation routine sets the IRP stack location in a driver-allocated IRP to that of the caller.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in, out | Pointer to the IRP whose stack location is to be set. |  |

## 출처

- Microsoft Learn: [IoSetNextIrpStackLocation](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iosetnextirpstacklocation)
