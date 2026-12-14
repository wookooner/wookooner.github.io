---
title: "KIPI_BROADCAST_WORKER"
ko: "IPI 브로드캐스트 루틴"
kind: function
summary: "IpiGenericCall 루틴은 모든 프로세서에서 동시에 실행된다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[ntoskrnl.exe]]"
related: ["[[KeIpiGenericCall]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-kipi_broadcast_worker"
---

## 공식 설명

> The IpiGenericCall routine runs simultaneously on all processors.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at IPI_LEVEL. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Argument` | in | Supplies the value that was passed to the KeIpiGenericCall routine that called *IpiGenericCall*. | [[KeIpiGenericCall]] |

## 반환값

*IpiGenericCall* returns a driver-defined value.

## 출처

- Microsoft Learn: [KIPI_BROADCAST_WORKER](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-kipi_broadcast_worker)
