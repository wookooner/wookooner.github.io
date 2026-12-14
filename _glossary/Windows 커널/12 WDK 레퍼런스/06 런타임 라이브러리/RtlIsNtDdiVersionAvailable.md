---
title: "RtlIsNtDdiVersionAvailable"
ko: "DDI 버전 사용 가능 여부 확인"
kind: function
summary: "RtlIsNtDdiVersionAvailable 루틴은 지정한 버전의 Microsoft Windows DDI(device driver interface)를 사용할 수 있는지 판단한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlVerifyVersionInfo]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlisntddiversionavailable"
---

## 공식 설명

> The RtlIsNtDdiVersionAvailable routine determines if a specified version of the Microsoft Windows device driver interface (DDI) is available.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | Rtlver.lib |
| 최소 지원 | Available starting with Windows Vista. A compatibility library supports this routine in earlier versions of Windows (see Remarks section). |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Version` | in | The version of the Windows DDI that is available. |  |

## 반환값

RtlIsNtDdiVersionAvailable returns TRUE if the version of the Windows operating system that is running is the same or later than the version that the Version parameter specifies.

## 출처

- Microsoft Learn: [RtlIsNtDdiVersionAvailable](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlisntddiversionavailable)
