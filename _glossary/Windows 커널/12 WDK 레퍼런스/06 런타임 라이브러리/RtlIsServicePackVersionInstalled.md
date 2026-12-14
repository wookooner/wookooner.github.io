---
title: "RtlIsServicePackVersionInstalled"
ko: "서비스 팩 설치 여부 확인"
kind: function
summary: "RtlIsServicePackVersionInstalled 루틴은 지정한 서비스 팩 버전의 Microsoft Windows DDI(device driver interface)가 설치되어 있는지 판단한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlisservicepackversioninstalled"
---

## 공식 설명

> The RtlIsServicePackVersionInstalled routine determines if a specified service pack version of the Microsoft Windows device driver interface (DDI) is installed.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | Rtlver.lib |
| 최소 지원 | Available in Windows Vista and later versions of Windows. A compatibility library supports this routine in earlier versions of Windows (see Remarks section). |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Version` | in | The service pack version of the Windows DDI that is available. |  |

## 반환값

RtlIsServicePackVersionInstalled returns TRUE if the service pack version of the Windows operating system that is running is the same or later than the version that the Version parameter specifies.

## 출처

- Microsoft Learn: [RtlIsServicePackVersionInstalled](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlisservicepackversioninstalled)
