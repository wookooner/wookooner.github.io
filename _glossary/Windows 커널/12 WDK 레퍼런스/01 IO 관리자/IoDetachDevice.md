---
title: "IoDetachDevice"
ko: "장치 연결 해제"
kind: function
summary: "IoDetachDevice 루틴은 호출자의 장치 객체와 하위 드라이버의 장치 객체 사이의 연결을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iodetachdevice"
---

## 공식 설명

> The IoDetachDevice routine releases an attachment between the caller's device object and a lower driver's device object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `TargetDevice` | in, out | Pointer to the lower driver's device object. |  |

## 출처

- Microsoft Learn: [IoDetachDevice](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iodetachdevice)
