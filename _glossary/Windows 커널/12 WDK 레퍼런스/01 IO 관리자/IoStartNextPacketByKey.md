---
title: "IoStartNextPacketByKey"
ko: "키로 다음 패킷 시작"
kind: function
summary: "wdm.h의 IoStartNextPacketByKey 루틴은 지정한 장치 객체와 연결된 장치 큐에서 다음 I/O 요청 패킷을 큐에서 꺼낸다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iostartnextpacketbykey"
---

## 공식 설명

> The IoStartNextPacketByKey routine in wdm.h dequeues the next I/O request packet from the specified device object's associated device queue.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` | in | Pointer to the device object for which the IRP is to be dequeued. |  |
| `Cancelable` | in | Specifies whether IRPs in the device queue can be canceled. |  |
| `Key` | in | Specifies the sort key that determines which entry to remove from the queue. |  |

## 출처

- Microsoft Learn: [IoStartNextPacketByKey](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iostartnextpacketbykey)
