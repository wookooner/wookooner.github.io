---
title: "IoDisconnectInterrupt"
ko: "인터럽트 연결 해제"
kind: function
summary: "IoDisconnectInterrupt 루틴은 장치가 일시 중지되거나 제거될 때, 또는 드라이버가 언로드될 때 장치 드라이버의 인터럽트 객체 집합을 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iodisconnectinterrupt"
---

## 공식 설명

> The IoDisconnectInterrupt routine releases a device driver's set of interrupt object(s) when the device is paused or removed, or when the driver is being unloaded.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `InterruptObject` | in | A pointer to a KINTERRUPT structure. |  |

## 출처

- Microsoft Learn: [IoDisconnectInterrupt](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iodisconnectinterrupt)
