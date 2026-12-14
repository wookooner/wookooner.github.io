---
title: "IoIsErrorUserInduced"
ko: "사용자 유발 오류 여부"
kind: function
summary: "IoIsErrorUserInduced 루틴은 이동식 미디어 장치에 대한 요청을 처리하는 중 발생한 I/O 오류가 사용자로 인해 발생했는지 판단한다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioiserroruserinduced"
---

## 공식 설명

> The IoIsErrorUserInduced routine determines whether an I/O error encountered while processing a request to a removable-media device was caused by the user.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Status` | in | Specifies the current NTSTATUS value, usually within the driver's DpcForIsr routine. |  |

## 출처

- Microsoft Learn: [IoIsErrorUserInduced](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioiserroruserinduced)
